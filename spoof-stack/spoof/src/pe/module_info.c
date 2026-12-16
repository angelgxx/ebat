#include <stackspoof/module_info.h>
#include <stackspoof/pe_parser.h>
#include <stackspoof/spoof_config.h>

/* ============================================================================
 *  module_info_get_view — the workhorse
 * ============================================================================ */

spoof_status_t SPOOF_CALL module_info_get_view(uint64_t base,
                                               module_metadata_t* out_meta,
                                               pe_view_t* out_view) {
    if (!out_meta) return SPOOF_ERR_INVALID_ARG;
    if (base == 0) {
        out_meta->valid = 0;
        return SPOOF_ERR_INVALID_ARG;
    }

    /* Zero the output first so a partial failure leaves a safe state. */
    for (size_t i = 0; i < sizeof(*out_meta); i++)
        ((uint8_t*)out_meta)[i] = 0;
    out_meta->base  = base;
    out_meta->valid = 0;

    /* Parse the PE into a local view. If caller wants it too, copy later. */
    pe_view_t local_view;
    spoof_status_t st = pe_parse(base, &local_view);
    if (st != SPOOF_OK) {
        SPOOF_LOG_WARN("module_info_get: pe_parse failed for base=0x%016llx",
                       (unsigned long long)base);
        return st;
    }

    /* Fill metadata from the parsed view. */
    out_meta->time_date_stamp = local_view.time_date_stamp;
    out_meta->size_of_image   = local_view.size_of_image;
    out_meta->export_count    = local_view.exp_num_names;

    /* Extract .text section. Missing .text is a real failure — we can't
     * scan for gadgets without it. */
    uint64_t text_va = 0;
    uint32_t text_sz = 0;
    if (!pe_get_text_section(&local_view, &text_va, &text_sz)) {
        SPOOF_LOG_WARN("module_info_get: no .text section in base=0x%016llx",
                       (unsigned long long)base);
        return SPOOF_ERR_NO_ANCHOR;  /* .text is required for anchor scan */
    }
    out_meta->text_va   = text_va;
    out_meta->text_size = text_sz;

    out_meta->valid = 1;

    /* Copy the view to the caller if they asked for it. */
    if (out_view) {
        *out_view = local_view;
    }

    SPOOF_LOG_VERBOSE("module_info_get: base=0x%016llx ts=0x%08x soi=0x%08x "
                      ".text=0x%016llx+0x%x exports=%u",
                      (unsigned long long)base,
                      out_meta->time_date_stamp,
                      out_meta->size_of_image,
                      (unsigned long long)out_meta->text_va,
                      out_meta->text_size,
                      out_meta->export_count);

    return SPOOF_OK;
}

/* ============================================================================
 *  module_info_get — no view
 * ============================================================================ */

spoof_status_t SPOOF_CALL module_info_get(uint64_t base, module_metadata_t* out) {
    return module_info_get_view(base, out, NULL);
}

/* ============================================================================
 *  Cache key helpers
 * ============================================================================ */

int SPOOF_CALL module_info_matches(const module_metadata_t* cached,
                                   const module_metadata_t* fresh) {
    if (!cached || !fresh) return 0;
    if (!cached->valid || !fresh->valid) return 0;

    /* Same module if all three key components match. */
    if (cached->base != fresh->base) return 0;
    if (cached->time_date_stamp != fresh->time_date_stamp) return 0;
    if (cached->size_of_image != fresh->size_of_image) return 0;
    return 1;
}

void SPOOF_CALL module_info_build_key(const module_metadata_t* ntdll_meta,
                                      const module_metadata_t* kernel_meta,
                                      uint64_t* out_ntdll_base,
                                      uint32_t* out_ntdll_ts,
                                      uint32_t* out_ntdll_soi,
                                      uint64_t* out_kernel_base,
                                      uint32_t* out_kernel_ts,
                                      uint32_t* out_kernel_soi) {
    if (ntdll_meta) {
        if (out_ntdll_base) *out_ntdll_base = ntdll_meta->base;
        if (out_ntdll_ts)   *out_ntdll_ts   = ntdll_meta->time_date_stamp;
        if (out_ntdll_soi)  *out_ntdll_soi  = ntdll_meta->size_of_image;
    }
    if (kernel_meta) {
        if (out_kernel_base) *out_kernel_base = kernel_meta->base;
        if (out_kernel_ts)   *out_kernel_ts   = kernel_meta->time_date_stamp;
        if (out_kernel_soi)  *out_kernel_soi  = kernel_meta->size_of_image;
    }
}

/* ============================================================================
 *  Debug
 * ============================================================================ */

void SPOOF_CALL module_info_dump(const module_metadata_t* meta) {
    if (!meta) {
        SPOOF_LOG_FN("[spoof][mod] <null>\n");
        return;
    }
    if (!meta->valid) {
        SPOOF_LOG_FN("[spoof][mod] base=0x%016llx INVALID\n",
                     (unsigned long long)meta->base);
        return;
    }
    SPOOF_LOG_FN("[spoof][mod] base=0x%016llx ts=0x%08x soi=0x%08x "
                 ".text=0x%016llx+0x%x exports=%u\n",
                 (unsigned long long)meta->base,
                 meta->time_date_stamp,
                 meta->size_of_image,
                 (unsigned long long)meta->text_va,
                 meta->text_size,
                 meta->export_count);
}
