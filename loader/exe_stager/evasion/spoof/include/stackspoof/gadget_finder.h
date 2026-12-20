#ifndef STACKSPOOF_GADGET_FINDER_H
#define STACKSPOOF_GADGET_FINDER_H

#include <stackspoof/spoof_types.h>

#ifdef __cplusplus
extern "C" {
#endif

/* ============================================================================
 *  Public API
 * ============================================================================ */

spoof_status_t SPOOF_CALL gadget_finder_find_all(anchor_cache_entry_t* out);

/**
 * gadget_finder_find_retaddr — find retaddr inside a specific function.
 *
 * Resolves `export_hash` inside `module_base`'s PE view, then scans the
 * first `max_scan_bytes` of the function for the first call instruction.
 * Returns the VA immediately after that call (i.e., a valid retaddr).
 *
 * This is the low-level primitive used by the full pipeline for both
 * RtlUserThreadStart and BaseThreadInitThunk. Also available for
 * callers who need to find a retaddr in some other export.
 *
 * @param module_base     Module base address.
 * @param export_hash     ROR13 hash of the export name.
 * @param max_scan_bytes  Max bytes to scan from function start (0 = default 0x80).
 *
 * @return Retaddr VA, or 0 if not found or validation failed.
 */
uint64_t SPOOF_CALL gadget_finder_find_retaddr(uint64_t module_base,
                                               uint64_t export_hash,
                                               size_t   max_scan_bytes);

/**
 * gadget_finder_find_jmp_rbx — find jmp [rbx] gadget in a module's .text.
 *
 * @param module_base  Module base address.
 *
 * @return Gadget VA, or 0 if not found.
 */
uint64_t SPOOF_CALL gadget_finder_find_jmp_rbx(uint64_t module_base);

/**
 * gadget_finder_find_syscall_ret — find syscall; ret gadget in a module's .text.
 *
 * @param module_base  Module base address.
 *
 * @return Gadget VA, or 0 if not found.
 */
uint64_t SPOOF_CALL gadget_finder_find_syscall_ret(uint64_t module_base);

/* ============================================================================
 *  Debug
 * ============================================================================ */

/**
 * gadget_finder_dump — print all anchors from a cache entry to stderr.
 *
 * Prints each anchor with its base-relative offset (base + 0xNNNN), so
 * during bring-up you can cross-check against a disassembler.
 */
void SPOOF_CALL gadget_finder_dump(const anchor_cache_entry_t* entry);

#ifdef __cplusplus
}
#endif

#endif /* STACKSPOOF_GADGET_FINDER_H */
