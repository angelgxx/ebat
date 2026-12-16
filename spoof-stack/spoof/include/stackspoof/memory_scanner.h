#ifndef STACKSPOOF_MEMORY_SCANNER_H
#define STACKSPOOF_MEMORY_SCANNER_H

#include <stackspoof/spoof_types.h>

#ifdef __cplusplus
extern "C" {
#endif

/* ============================================================================
 *  Result struct
 * ============================================================================ */

/**
 * scan_match_t — one matched location.
 *
 * `offset` is relative to the scan base (0 = first byte of the range).
 * `address` is the absolute VA (base + offset). Callers can use either.
 */
typedef struct scan_match {
    uint64_t address;     /* absolute VA of the match start */
    uint64_t offset;      /* offset from scan base          */
} scan_match_t;

/* ============================================================================
 *  Callback types
 * ============================================================================ */

/**
 * scan_callback_t — called for each match.
 *
 * @param match      The matched location.
 * @param user_data  Opaque pointer from scan_pattern_all().
 *
 * @return Non-zero to stop scanning, 0 to continue.
 */
typedef int (*scan_callback_t)(const scan_match_t* match, void* user_data);

/* ============================================================================
 *  Scanning
 * ============================================================================ */

/**
 * scan_pattern — find the first occurrence of a masked pattern.
 *
 * Scans the byte range [base, base + size) for the first position where
 * `bytes[j] & mask[j] == pat[j] & mask[j]` for all j in [0, pat_len).
 *
 * @param base     Start of the memory range.
 * @param size     Length of the range (bytes). If 0, returns 0.
 * @param pat      Pattern bytes (length pat_len, 1..8).
 * @param mask     Mask bytes (same length as pat). 0xFF = exact match,
 *                 0x00 = wildcard. If mask is NULL, all bytes are exact.
 * @param pat_len  Pattern length (1..8). Values > 8 rejected.
 *
 * @return Absolute VA of the first match, or 0 if no match found.
 *
 * Thread-safe: yes (pure read-only scan).
 *
 * Performance: ~1-2 bytes per cycle on x64 for typical patterns with a
 * non-wildcard first byte. For a 2 MiB ntdll .text, this is ~1-2 ms.
 */
uint64_t SPOOF_CALL scan_pattern(uint64_t base,
                                 size_t size,
                                 const uint8_t* pat,
                                 const uint8_t* mask,
                                 size_t pat_len);

/**
 * scan_pattern_all — find every occurrence of a masked pattern.
 *
 * Calls `callback` for each match, in ascending address order. Stops early
 * if the callback returns non-zero.
 *
 * @param base       Start of the range.
 * @param size       Length of the range.
 * @param pat        Pattern bytes.
 * @param mask       Mask bytes, or NULL for exact-match.
 * @param pat_len    Pattern length.
 * @param callback   Called for each match. Return non-zero to stop.
 * @param user_data  Passed through to callback unchanged.
 *
 * @return Number of matches visited (including the one that stopped, if
 *         callback returned non-zero).
 */
size_t SPOOF_CALL scan_pattern_all(uint64_t base,
                                   size_t size,
                                   const uint8_t* pat,
                                   const uint8_t* mask,
                                   size_t pat_len,
                                   scan_callback_t callback,
                                   void* user_data);

/* ============================================================================
 *  Convenience wrappers for common patterns
 *
 *  These wrap scan_pattern() with the byte sequences the engine cares about
 *  most. Each returns the VA of the first match, or 0.
 * ============================================================================ */

/**
 * scan_jmp_rbx — find `jmp [rbx]` (FF 23).
 */
uint64_t SPOOF_CALL scan_jmp_rbx(uint64_t base, size_t size);

/**
 * scan_call_rbx — find `call [rbx]` (FF 13).
 */
uint64_t SPOOF_CALL scan_call_rbx(uint64_t base, size_t size);

/**
 * scan_syscall_ret — find `syscall; ret` (0F 05 C3).
 */
uint64_t SPOOF_CALL scan_syscall_ret(uint64_t base, size_t size);

/**
 * scan_ret — find any `ret` (C3).
 *
 * NOTE: this will find the very first `ret` in .text — usually deep inside
 * some function. Do NOT use the returned address as a stand-alone anchor;
 * use it only as a "there is a ret somewhere here" check.
 */
uint64_t SPOOF_CALL scan_ret(uint64_t base, size_t size);

/**
 * scan_retaddr_after_call — find a return address after a `call` targeting
 *                           `expected_target`.
 *
 * Scans for `E8 rel32` (direct relative call) where `rel32` resolves to
 * `expected_target`. Returns the VA immediately after the call (i.e. the
 * instruction following the call), which is the legitimate return address
 * the CPU would push.
 *
 * Also recognizes `FF 15 disp32` (call [rip+disp32]) and `FF D0..D7`
 * (call reg) — but those do NOT have a statically-known target, so they
 * are only matched if `expected_target` is 0 (meaning "any call").
 *
 * @param base             Start of scan (typically .text VA).
 * @param size             Length of scan.
 * @param expected_target  Target address that the call must resolve to.
 *                         If 0, matches the first call of any kind.
 *
 * @return VA immediately after the call instruction, or 0 if not found.
 */
uint64_t SPOOF_CALL scan_retaddr_after_call(uint64_t base,
                                            size_t size,
                                            uint64_t expected_target);

/**
 * scan_first_call_retaddr — find the return address of the FIRST call in a range.
 *
 * Scans for `E8`, `FF 15`, or `FF D0..D7` and returns the VA right after
 * the first one found. Used to find a "reasonable" return address inside a
 * function when its exact call target is unknown (e.g. BaseThreadInitThunk
 * calls an arbitrary StartAddress).
 *
 * @param base       Start of scan (typically function start).
 * @param max_bytes  Maximum bytes to scan from `base`. Usually 0x80..0x200.
 *
 * @return VA immediately after the first call, or 0 if not found.
 */
uint64_t SPOOF_CALL scan_first_call_retaddr(uint64_t base, size_t max_bytes);

/* ============================================================================
 *  Statistics (optional)
 * ============================================================================ */

/**
 * scan_count_bytes — count how many times a byte value appears in a range.
 *
 * Diagnostic helper. Not used by the engine; useful for tests and manual
 * analysis (e.g. "does .text contain any E8 bytes at all?").
 */
size_t SPOOF_CALL scan_count_bytes(uint64_t base, size_t size, uint8_t value);

#ifdef __cplusplus
}
#endif

#endif /* STACKSPOOF_MEMORY_SCANNER_H */
