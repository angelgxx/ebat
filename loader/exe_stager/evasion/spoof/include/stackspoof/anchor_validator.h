
#ifndef STACKSPOOF_ANCHOR_VALIDATOR_H
#define STACKSPOOF_ANCHOR_VALIDATOR_H

#include <stackspoof/spoof_types.h>

#ifdef __cplusplus
extern "C" {
#endif

/* ============================================================================
 *  Retaddr validation
 * ============================================================================ */


int SPOOF_CALL anchor_validate_retaddr(uint64_t cand,
                                       uint64_t text_va,
                                       size_t   text_size);

/**
 * anchor_validate_retaddr_strict — stricter version requiring exact call target.
 *
 * Same as anchor_validate_retaddr(), but additionally checks that if the
 * preceding instruction is `E8 rel32`, the computed call target equals
 * `expected_target`. This rejects coincidental E8 bytes whose rel32 does
 * not actually point where we think.
 *
 * If the preceding instruction is FF 15 or FF D0..D7, `expected_target` is
 * not checked (those are indirect calls — target unknown statically).
 *
 * @param cand             Candidate return address.
 * @param text_va          Start of .text section.
 * @param text_size        Size of .text.
 * @param expected_target  Expected call target (e.g. BaseThreadInitThunk).
 *                         If 0, this check is skipped (equivalent to non-strict).
 *
 * @return 1 if valid, 0 otherwise.
 */
int SPOOF_CALL anchor_validate_retaddr_strict(uint64_t cand,
                                              uint64_t text_va,
                                              size_t   text_size,
                                              uint64_t expected_target);

/* ============================================================================
 *  Gadget validation
 * ============================================================================ */

/**
 * anchor_validate_gadget — verify that `cand` matches a pattern inside .text.
 *
 * Checks:
 *   1. `cand` lies inside [text_va, text_va + text_size).
 *   2. Bytes at `cand` match `pattern` (respecting `mask`).
 *
 * @param cand       Candidate gadget address.
 * @param text_va    Start of .text.
 * @param text_size  Size of .text.
 * @param pattern    Pattern bytes (up to 8).
 * @param mask       Mask bytes (same length as pattern).
 * @param pat_len    Pattern length.
 *
 * @return 1 if valid, 0 otherwise.
 */
int SPOOF_CALL anchor_validate_gadget(uint64_t cand,
                                      uint64_t text_va,
                                      size_t   text_size,
                                      const uint8_t* pattern,
                                      const uint8_t* mask,
                                      size_t pat_len);

/* ============================================================================
 *  Range validation
 * ============================================================================ */

/**
 * anchor_in_range — check that an address lies inside [base, base + size).
 *
 * Convenience predicate. Rejects wraparound (base + size overflowing).
 */
SPOOF_INLINE int anchor_in_range(uint64_t addr, uint64_t base, size_t size) {
    if (size == 0) return 0;
    if (base + size < base) return 0;  /* overflow */
    return addr >= base && addr < base + size;
}

#ifdef __cplusplus
}
#endif

#endif /* STACKSPOOF_ANCHOR_VALIDATOR_H */
