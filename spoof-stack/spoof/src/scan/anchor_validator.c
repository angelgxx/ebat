#include <stackspoof/anchor_validator.h>
#include <stackspoof/spoof_config.h>

/* ============================================================================
 *  anchor_validate_retaddr
 * ============================================================================ */

int SPOOF_CALL anchor_validate_retaddr(uint64_t cand,
                                       uint64_t text_va,
                                       size_t   text_size) {
    return anchor_validate_retaddr_strict(cand, text_va, text_size, 0);
}

int SPOOF_CALL anchor_validate_retaddr_strict(uint64_t cand,
                                              uint64_t text_va,
                                              size_t   text_size,
                                              uint64_t expected_target) {
    if (!anchor_in_range(cand, text_va, text_size)) return 0;

    /* We need at least 6 bytes before cand to check all instruction forms.
     * If cand - 6 < text_va, we can only check the shorter forms; but in
     * practice a retaddr at the very start of .text is impossible (a call
     * instruction precedes it, and that instruction is also in .text). */
    if (cand < 6) return 0;
    uint64_t min_before = cand - 6;
    if (min_before < text_va) return 0;

    const uint8_t* p = (const uint8_t*)(cand - 6);

    /* FF 15 disp32 — call [rip+disp32] — 6-byte form.
     * Byte layout: [p+0]=0xFF, [p+1]=0x15, [p+2..p+5]=disp32.
     * Retaddr = cand = p + 6.
     * This is an indirect call (target unknown). If expected_target is
     * non-zero, we can't verify — but the call itself is valid. */
    if (p[0] == 0xFF && p[1] == 0x15) {
        return 1;
    }

    /* E8 rel32 — direct relative call — 5-byte form.
     * Byte layout: [p+1]=0xE8, [p+2..p+5]=rel32.
     * Retaddr = p + 6 = (p+1) + 5. */
    if (p[1] == 0xE8) {
        if (expected_target == 0) return 1;
        int32_t rel = *(const int32_t*)(p + 2);
        /* Target = address_of_call_instruction + instruction_length + rel
         *        = (cand - 5) + 5 + rel
         *        = cand + rel. */
        uint64_t target = cand + (uint64_t)(int64_t)rel;
        if (target == expected_target) return 1;
        /* Fall through to check FF D0..D7 — maybe the real call starts later? */
    }

    /* FF D0..D7 — call reg — 2-byte form.
     * Byte layout: [p+4]=0xFF, [p+5]=D0..D7.
     * Retaddr = p + 6 = cand. */
    if (p[4] == 0xFF && (p[5] & 0xF8) == 0xD0) {
        return 1;
    }

    return 0;
}

/* ============================================================================
 *  anchor_validate_gadget
 * ============================================================================ */

int SPOOF_CALL anchor_validate_gadget(uint64_t cand,
                                      uint64_t text_va,
                                      size_t   text_size,
                                      const uint8_t* pattern,
                                      const uint8_t* mask,
                                      size_t pat_len) {
    if (!pattern || !mask || pat_len == 0 || pat_len > 8) return 0;
    if (!anchor_in_range(cand, text_va, text_size)) return 0;
    /* Pattern must fully fit inside the range. */
    if (cand + pat_len > text_va + text_size) return 0;

    const uint8_t* p = (const uint8_t*)cand;
    for (size_t i = 0; i < pat_len; i++) {
        if ((p[i] & mask[i]) != (pattern[i] & mask[i])) return 0;
    }
    return 1;
}
