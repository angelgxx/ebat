/* ============================================================================
 *  stackspoof — single-file stack spoofing engine for Windows x64
 *
 *  File:      sphinx_hash.h
 *  Purpose:   Hash functions for name-based export resolution and byte-pattern
 *             identification. The "Sphinx" hash family is a set of small,
 *             fast, position-independent rolling hashes used to match export
 *             names, module names, and gadget byte patterns without relying
 *             on hard-coded addresses.
 *
 *  Design notes:
 *
 *    - ROR13 is the classic Sphinx-style hash: each byte is rotated right
 *      by 13 bits and added. Case-insensitive (A-Z folded to a-z). It is
 *      the primary hash for export-name resolution because it is cheap
 *      and produces good distribution for ASCII names.
 *
 *    - FNV1a (64-bit) is used for longer identifiers where ROR13's 13-bit
 *      rotation may produce collisions. It is also case-insensitive in this
 *      implementation (identical folding rules).
 *
 *    - CRC32C (Castagnoli) is used for byte-pattern fingerprinting where
 *      we want a compact, well-distributed checksum (e.g. to detect
 *      duplicate candidates during anchor discovery).
 *
 *    - All hashes treat A-Z and a-z as identical for ASCII inputs. For
 *      UTF-16 (module names from PEB), only the low byte of each code unit
 *      is used — valid for all Windows module names, which are ASCII.
 *
 *  Usage:
 *
 *      uint64_t h = sphinx_hash_ascii("ntdll.dll");
 *      uint64_t g = sphinx_hash_utf16(buf, byte_len);
 *      uint32_t c = sphinx_hash_crc32c(data, len);
 *
 *  All functions are pure, reentrant, and thread-safe.
 * ============================================================================ */

#ifndef STACKSPOOF_SPHINX_HASH_H
#define STACKSPOOF_SPHINX_HASH_H

#include <stackspoof/spoof_types.h>

#ifdef __cplusplus
extern "C" {
#endif

/* ============================================================================
 *  ROR13 — primary "Sphinx" hash
 * ============================================================================ */

/**
 * sphinx_ror13_step — advance the hash by one byte.
 *
 * Rotate h right by 13 bits (within 64-bit width), then add the byte.
 * This is the same rotation+add step used by classic Sphinx/Shellcode
 * export hashing, extended to 64-bit width.
 *
 * @param h  Current hash value.
 * @param c  Byte to fold in. Caller should pre-fold A-Z to a-z for ASCII.
 *
 * @return Updated hash value.
 */
SPOOF_INLINE uint64_t sphinx_ror13_step(uint64_t h, uint8_t c) {
    h = (h >> 13) | (h << (64 - 13));
    return h + (uint64_t)c;
}

/**
 * sphinx_hash_ascii — ROR13 hash of a NUL-terminated ASCII string.
 *
 * Case-insensitive: A-Z folded to a-z before hashing. Useful for
 * matching export names and module names.
 *
 * @param s  NUL-terminated string. Must not be NULL.
 *
 * @return 64-bit hash value. Empty string returns 0.
 */
uint64_t SPOOF_CALL sphinx_hash_ascii(const char* s);

/**
 * sphinx_hash_ascii_len — ROR13 hash of an ASCII buffer with explicit length.
 *
 * Unlike sphinx_hash_ascii, does NOT stop at NUL — useful for PE export
 * names that may be sub-slices of a larger buffer, or for hashing
 * binary data with the same algorithm.
 *
 * @param s    Buffer. Must not be NULL if len > 0.
 * @param len  Number of bytes to hash.
 *
 * @return 64-bit hash value.
 */
uint64_t SPOOF_CALL sphinx_hash_ascii_len(const char* s, size_t len);

/**
 * sphinx_hash_utf16 — ROR13 hash of a UTF-16 buffer (Windows module names).
 *
 * Only the low byte of each 16-bit code unit is hashed. This is correct
 * for all Windows module names, which are pure ASCII. Case-insensitive
 * folding is applied to the low byte.
 *
 * @param s          Pointer to UTF-16 characters.
 * @param len_bytes  Total byte length (must be even).
 *
 * @return 64-bit hash value.
 */
uint64_t SPOOF_CALL sphinx_hash_utf16(const uint16_t* s, uint16_t len_bytes);

/* ============================================================================
 *  FNV1a (64-bit) — secondary hash for longer identifiers
 * ============================================================================ */

/**
 * sphinx_hash_fnv1a — FNV1a-64 hash of a NUL-terminated ASCII string.
 *
 * Case-insensitive. Uses the standard FNV-1a constants (offset basis
 * 0xcbf29ce484222325, prime 0x100000001b3). Better distribution than
 * ROR13 for long names (>16 bytes) where ROR13 may have weak diffusion.
 *
 * @param s  NUL-terminated string. Must not be NULL.
 *
 * @return 64-bit hash value.
 */
uint64_t SPOOF_CALL sphinx_hash_fnv1a(const char* s);

/**
 * sphinx_hash_fnv1a_len — FNV1a-64 hash of an ASCII buffer with length.
 *
 * @param s    Buffer. Must not be NULL if len > 0.
 * @param len  Number of bytes.
 *
 * @return 64-bit hash value.
 */
uint64_t SPOOF_CALL sphinx_hash_fnv1a_len(const char* s, size_t len);

/* ============================================================================
 *  CRC32C (Castagnoli) — byte-pattern fingerprinting
 * ============================================================================ */

/**
 * sphinx_hash_crc32c — CRC32C of a byte buffer.
 *
 * Uses the Castagnoli polynomial (0x1EDC6F41, reflected 0x82F63B78). Not
 * case-folded — this is a raw byte checksum. Used to fingerprint gadget
 * byte patterns and deduplicate candidates during anchor discovery.
 *
 * Note: not cryptographically secure. Do not use for authentication.
 *
 * @param data  Buffer. Must not be NULL if len > 0.
 * @param len   Number of bytes.
 *
 * @return 32-bit CRC.
 */
uint32_t SPOOF_CALL sphinx_hash_crc32c(const void* data, size_t len);

/**
 * sphinx_hash_crc32c_update — incremental CRC32C update.
 *
 * Allows hashing data in chunks: start with crc = 0, call repeatedly.
 * Result of the final call is the full CRC.
 *
 * @param crc   Current CRC (0 for a fresh computation).
 * @param data  Buffer. Must not be NULL if len > 0.
 * @param len   Number of bytes.
 *
 * @return Updated CRC.
 */
uint32_t SPOOF_CALL sphinx_hash_crc32c_update(uint32_t crc, const void* data, size_t len);

/* ============================================================================
 *  Convenience wrappers
 * ============================================================================ */

/**
 * sphinx_hash_module — hash a module name given as a NUL-terminated ASCII
 *                      string with or without ".dll" suffix.
 *
 * Convenience wrapper: it hashes the name as-is (lowercased), WITHOUT
 * stripping or adding ".dll". Callers should pass the canonical name
 * ("ntdll.dll", "kernel32.dll", etc.).
 *
 * @param name  NUL-terminated module name. Must not be NULL.
 *
 * @return 64-bit ROR13 hash.
 */
SPOOF_INLINE uint64_t sphinx_hash_module(const char* name) {
    return sphinx_hash_ascii(name);
}

/* ============================================================================
 *  Compile-time hash macro (for table initializers)
 * ============================================================================ */

/**
 * SPOOF_HASH_CT — compile-time ROR13 hash of a string literal.
 *
 * Because ROR13 is a simple fold, it cannot be evaluated by the preprocessor.
 * This macro instead relies on the compiler constant-folding a __builtin_
 * or a constexpr function. For GCC/Clang, we provide an inline function
 * that the compiler will fold at -O1 and above.
 *
 * Usage:
 *     static const uint64_t H_NTDLL = SPOOF_HASH_CT("ntdll.dll");
 *
 * Note: this is evaluated at runtime unless the compiler folds it. For
 * truly static tables, use pre-computed values in hash_tables.c.
 */
#if defined(__GNUC__) || defined(__clang__)
SPOOF_INLINE uint64_t sphinx_hash_ascii_ct(const char* s) {
    uint64_t h = 0;
    while (*s) {
        uint8_t c = (uint8_t)*s++;
        if (c >= 'A' && c <= 'Z') c += 0x20;
        h = sphinx_ror13_step(h, c);
    }
    return h;
}
#  define SPOOF_HASH_CT(s)  sphinx_hash_ascii_ct(s)
#else
#  define SPOOF_HASH_CT(s)  sphinx_hash_ascii(s)
#endif

#ifdef __cplusplus
}
#endif

#endif /* STACKSPOOF_SPHINX_HASH_H */
