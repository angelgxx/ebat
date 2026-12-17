#include <stackspoof/memory_scanner.h>
#include <stackspoof/spoof_config.h>

/* ============================================================================
 *  Internal helpers
 * ============================================================================ */

/* Max pattern length supported by the fast paths. */
#define SCAN_MAX_PATTERN  8u

/* Match `pat[0..len)` against `data[0..len)` using `mask`.
 * Caller guarantees `data` has at least `len` bytes available. */
static inline int bytes_match(const uint8_t* data,
                              const uint8_t* pat,
                              const uint8_t* mask,
                              size_t len) {
    for (size_t i = 0; i < len; i++) {
        if ((data[i] & mask[i]) != (pat[i] & mask[i])) return 0;
    }
    return 1;
}

/* ============================================================================
 *  scan_pattern — first match only
 * ============================================================================ */

uint64_t SPOOF_CALL scan_pattern(uint64_t base,
                                 size_t size,
                                 const uint8_t* pat,
                                 const uint8_t* mask,
                                 size_t pat_len) {
    if (!pat || !mask || pat_len == 0 || pat_len > SCAN_MAX_PATTERN) return 0;
    if (size < pat_len || !base) return 0;

    const uint8_t* p = (const uint8_t*)base;
    const size_t limit = size - pat_len;  /* last valid start index */

    /* Fast path: first byte is exact (most common case in our pattern set).
     * We scan for the first byte, then check the rest of the pattern only
     * when the first byte matches. This is the memchr trick, but inline. */
    const uint8_t first_pat  = pat[0];
    const uint8_t first_mask = mask[0];

    if (first_mask == 0xFF) {
        for (size_t i = 0; i <= limit; i++) {
            if (p[i] != first_pat) continue;
            if (bytes_match(p + i, pat, mask, pat_len)) {
                return base + i;
            }
        }
        return 0;
    }

    /* Fallback: wildcard first byte — check all bytes at each position. */
    for (size_t i = 0; i <= limit; i++) {
        if (bytes_match(p + i, pat, mask, pat_len)) {
            return base + i;
        }
    }
    return 0;
}

/* ============================================================================
 *  scan_pattern_all — collect every match
 * ============================================================================ */

size_t SPOOF_CALL scan_pattern_all(uint64_t base,
                                   size_t size,
                                   const uint8_t* pat,
                                   const uint8_t* mask,
                                   size_t pat_len,
                                   scan_callback_t callback,
                                   void* user_data) {
    if (!pat || !mask || pat_len == 0 || pat_len > SCAN_MAX_PATTERN) return 0;
    if (!callback) return 0;
    if (size < pat_len || !base) return 0;

    const uint8_t* p = (const uint8_t*)base;
    const size_t limit = size - pat_len;
    size_t matches = 0;

    const uint8_t first_pat  = pat[0];
    const uint8_t first_mask = mask[0];

    for (size_t i = 0; i <= limit; i++) {
        if (first_mask == 0xFF && p[i] != first_pat) continue;
        if (!bytes_match(p + i, pat, mask, pat_len)) continue;

        scan_match_t m;
        m.address = base + i;
        m.offset  = i;
        matches++;

        if (callback(&m, user_data) != 0) break;
    }
    return matches;
}

/* ============================================================================
 *  Convenience wrappers
 * ============================================================================ */

uint64_t SPOOF_CALL scan_jmp_rbx(uint64_t base, size_t size) {
    static const uint8_t mask[2] = {0xFF, 0xFF};
    /* The asm proxy loads RBX with the address of its .fixup label and expects
     * the returned-to gadget to transfer control to RBX. Both `jmp rbx`
     * (FF E3) and `call rbx` (FF D3) do that; `jmp [rbx]` (FF 23) would treat
     * RBX as a pointer-to-pointer and is NOT compatible with `lea rbx,[.fixup]`. */
    static const uint8_t pat_jmp_rbx[2]  = {0xFF, 0xE3};
    static const uint8_t pat_call_rbx[2] = {0xFF, 0xD3};
    uint64_t a = scan_pattern(base, size, pat_jmp_rbx, mask, 2);
    if (a) return a;
    return scan_pattern(base, size, pat_call_rbx, mask, 2);
}

uint64_t SPOOF_CALL scan_call_rbx(uint64_t base, size_t size) {
    static const uint8_t pat[2]  = {0xFF, 0x13};
    static const uint8_t mask[2] = {0xFF, 0xFF};
    return scan_pattern(base, size, pat, mask, 2);
}

uint64_t SPOOF_CALL scan_syscall_ret(uint64_t base, size_t size) {
    static const uint8_t pat[3]  = {0x0F, 0x05, 0xC3};
    static const uint8_t mask[3] = {0xFF, 0xFF, 0xFF};
    return scan_pattern(base, size, pat, mask, 3);
}

uint64_t SPOOF_CALL scan_ret(uint64_t base, size_t size) {
    static const uint8_t pat[1]  = {0xC3};
    static const uint8_t mask[1] = {0xFF};
    return scan_pattern(base, size, pat, mask, 1);
}

/* ============================================================================
 *  Return-address discovery
 * ============================================================================ */

uint64_t SPOOF_CALL scan_retaddr_after_call(uint64_t base,
                                            size_t size,
                                            uint64_t expected_target) {
    if (!base || size < 5) return 0;

    const uint8_t* p = (const uint8_t*)base;
    const size_t limit_e8    = size - 5;   /* E8 rel32 is 5 bytes */
    const size_t limit_ff15  = size - 6;   /* FF 15 disp32 is 6 bytes */

    for (size_t i = 0; i <= limit_e8; i++) {
        uint8_t op = p[i];

        /* E8 rel32 — direct relative call, 5 bytes.
         * Return address = address of the instruction after the call. */
        if (op == 0xE8) {
            int32_t rel = *(const int32_t*)(p + i + 1);
            /* Base + i is the call instruction address. Target is base+i+5+rel.
             * We compute with 64-bit arithmetic to avoid overflow. */
            uint64_t target = base + i + 5 + (uint64_t)(int64_t)rel;
            if (expected_target == 0 || target == expected_target) {
                return base + i + 5;
            }
            /* Skip past the call to save time — a 5-byte call can't
             * contain another call start inside its rel32. */
            i += 4;
            continue;
        }

        /* FF 15 disp32 — indirect call via RIP-relative memory.
         * The target is not statically known. Return address = +6. */
        if (op == 0xFF && i <= limit_ff15 && p[i + 1] == 0x15) {
            if (expected_target == 0) {
                return base + i + 6;
            }
            i += 5;  /* skip past */
            continue;
        }

        /* FF D0..D7 — indirect call via register (call rax..rdi).
         * Target unknown. Return address = +2. */
        if (op == 0xFF && (p[i + 1] & 0xF8) == 0xD0) {
            if (expected_target == 0) {
                return base + i + 2;
            }
            i += 1;
            continue;
        }
    }
    return 0;
}

uint64_t SPOOF_CALL scan_first_call_retaddr(uint64_t base, size_t max_bytes) {
    /* expected_target == 0 means "first call of any kind". */
    return scan_retaddr_after_call(base, max_bytes, 0);
}

/* ============================================================================
 *  Byte counting (diagnostic)
 * ============================================================================ */

size_t SPOOF_CALL scan_count_bytes(uint64_t base, size_t size, uint8_t value) {
    if (!base || size == 0) return 0;
    const uint8_t* p = (const uint8_t*)base;
    size_t n = 0;
    for (size_t i = 0; i < size; i++) {
        if (p[i] == value) n++;
    }
    return n;
}
