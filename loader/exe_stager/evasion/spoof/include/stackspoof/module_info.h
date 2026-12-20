#ifndef STACKSPOOF_MODULE_INFO_H
#define STACKSPOOF_MODULE_INFO_H

#include <stackspoof/spoof_types.h>
#include <stackspoof/pe_parser.h>

#ifdef __cplusplus
extern "C" {
#endif

/* ============================================================================
 *  Module metadata bundle
 *
 *  Everything the anchor cache and the gadget finder need to know about a
 *  loaded module. Filled by module_info_get().
 *
 *  Fields:
 *    base           — module base address
 *    time_date_stamp — PE TimeDateStamp (cache key component #1)
 *    size_of_image  — PE SizeOfImage (cache key component #2)
 *    text_va        — VA of .text section
 *    text_size      — virtual size of .text section
 *    export_count   — number of named exports (diagnostic)
 *    valid          — 1 if all fields are trustworthy, 0 otherwise
 * ============================================================================ */

typedef struct module_metadata {
    uint64_t base;
    uint32_t time_date_stamp;
    uint32_t size_of_image;
    uint64_t text_va;
    uint32_t text_size;
    uint32_t export_count;
    uint8_t  valid;
    uint8_t  reserved[7];
} module_metadata_t;

/* ============================================================================
 *  Public API
 * ============================================================================ */

/**
 * module_info_get — extract all metadata for a module at `base`.
 *
 * Internally:
 *   1. pe_validate(base)
 *   2. pe_parse(base, &view)
 *   3. pe_get_text_section(&view, &text_va, &text_size)
 *   4. copy TimeDateStamp, SizeOfImage, export count into out
 *
 * On any failure returns a non-OK status and marks out->valid = 0.
 * The caller may still inspect out->base (always set) but should not rely
 * on other fields.
 *
 * @param base  Module base address (e.g. from peb_get_ntdll_base()).
 * @param out   Non-NULL, caller-provided bundle.
 *
 * @return SPOOF_OK on success,
 *         SPOOF_ERR_INVALID_ARG if out is NULL or base is 0,
 *         SPOOF_ERR_BAD_PE_HEADER if the PE is malformed or not PE64,
 *         SPOOF_ERR_NO_ANCHOR if .text section is missing (rare).
 */
spoof_status_t SPOOF_CALL module_info_get(uint64_t base, module_metadata_t* out);

/**
 * module_info_get_view — same as module_info_get, but also fills a full pe_view_t.
 *
 * For callers that need to do more than just metadata (e.g. resolve exports
 * inside the same module). The output `view` is a complete parsed PE view
 * that can be passed to pe_resolve_export(), pe_find_section(), etc.
 *
 * @param base  Module base address.
 * @param out_meta  Non-NULL. Receives metadata bundle.
 * @param out_view  Optional. If non-NULL, receives full parsed view.
 *
 * @return Same as module_info_get().
 */
spoof_status_t SPOOF_CALL module_info_get_view(uint64_t base,
                                               module_metadata_t* out_meta,
                                               pe_view_t* out_view);

/* ============================================================================
 *  Cache key helpers
 *
 *  The anchor cache invalidates on (base, TimeDateStamp, SizeOfImage) changes.
 *  These helpers centralize the "is this the same module?" comparison so
 *  the cache code doesn't duplicate the logic.
 * ============================================================================ */

/**
 * module_info_matches — check whether a cached module snapshot is still valid.
 *
 * Compares (base, time_date_stamp, size_of_image) against a freshly-fetched
 * metadata bundle. If all three match, the module has not changed since
 * the cache was built.
 *
 * @param cached  Metadata captured when cache was built.
 * @param fresh   Metadata from module_info_get() on the current process.
 *
 * @return 1 if same module, 0 if changed.
 */
int SPOOF_CALL module_info_matches(const module_metadata_t* cached,
                                   const module_metadata_t* fresh);

/**
 * module_info_build_key — fill a cache key from module metadata.
 *
 * Convenience: takes two module_metadata_t (ntdll + kernel32) and produces
 * the (base, ts, soi) tuple that anchor_cache_entry_t expects.
 *
 * @param ntdll_meta    Non-NULL.
 * @param kernel_meta   Non-NULL.
 * @param out_ntdll_base     Receives ntdll base.
 * @param out_ntdll_ts       Receives ntdll TimeDateStamp.
 * @param out_ntdll_soi      Receives ntdll SizeOfImage.
 * @param out_kernel_base    Receives kernel base.
 * @param out_kernel_ts      Receives kernel TimeDateStamp.
 * @param out_kernel_soi     Receives kernel SizeOfImage.
 */
void SPOOF_CALL module_info_build_key(const module_metadata_t* ntdll_meta,
                                      const module_metadata_t* kernel_meta,
                                      uint64_t* out_ntdll_base,
                                      uint32_t* out_ntdll_ts,
                                      uint32_t* out_ntdll_soi,
                                      uint64_t* out_kernel_base,
                                      uint32_t* out_kernel_ts,
                                      uint32_t* out_kernel_soi);

/* ============================================================================
 *  Debug
 * ============================================================================ */

/**
 * module_info_dump — print a module_metadata_t to stderr.
 */
void SPOOF_CALL module_info_dump(const module_metadata_t* meta);

#ifdef __cplusplus
}
#endif

#endif /* STACKSPOOF_MODULE_INFO_H */
