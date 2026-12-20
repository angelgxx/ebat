#include <stackspoof/gadget_finder.h>
#include <stackspoof/peb_walk.h>
#include <stackspoof/pe_parser.h>
#include <stackspoof/module_info.h>
#include <stackspoof/memory_scanner.h>
#include <stackspoof/anchor_validator.h>
#include <stackspoof/hash_tables.h>
#include <stackspoof/spoof_config.h>


static uint64_t find_and_validate_retaddr(uint64_t function_va,
                                          size_t   max_scan,
                                          uint64_t text_va,
                                          size_t   text_size,
                                          uint64_t expected_target) {
    if (!function_va) return 0;
    if (max_scan == 0) max_scan = 0x80;

    uint64_t retaddr = scan_retaddr_after_call(function_va, max_scan, expected_target);
    if (!retaddr) {
        /* Fallback: try the "first call of any kind" mode. */
        retaddr = scan_first_call_retaddr(function_va, max_scan);
    }
    if (!retaddr) return 0;

    /* Validate the retaddr — must be preceded by a recognized call opcode
     * and lie inside .text. */
    if (!anchor_validate_retaddr_strict(retaddr, text_va, text_size, expected_target)) {
        SPOOF_LOG_WARN("find_and_validate_retaddr: validation failed for cand=0x%016llx",
                       (unsigned long long)retaddr);
        return 0;
    }
    return retaddr;
}

static uint64_t resolve_export_va(const pe_view_t* view, uint64_t hash) {
    return pe_resolve_export_full(view, hash);
}

/* ============================================================================
 *  Find retaddr for RtlUserThreadStart
 * ============================================================================ */

static uint64_t find_rtl_anchor(const module_metadata_t* ntdll_meta,
                                const pe_view_t* ntdll_view) {
    /* Primary: RtlUserThreadStart. */
    uint64_t fn = resolve_export_va(ntdll_view, spoof_hash_rtl_user_thread_start());
    if (fn) {
        uint64_t ra = find_and_validate_retaddr(fn, 0x100,
                                                ntdll_meta->text_va,
                                                ntdll_meta->text_size, 0);
        if (ra) {
            SPOOF_LOG_VERBOSE("rtl_anchor: RtlUserThreadStart retaddr=0x%016llx",
                              (unsigned long long)ra);
            return ra;
        }
    }

    /* Fallback 1: LdrInitializeThunk. */
    fn = resolve_export_va(ntdll_view, spoof_hash_ldr_initialize_thunk());
    if (fn) {
        uint64_t ra = find_and_validate_retaddr(fn, 0x100,
                                                ntdll_meta->text_va,
                                                ntdll_meta->text_size, 0);
        if (ra) {
            SPOOF_LOG_INFO("rtl_anchor: fallback to LdrInitializeThunk retaddr=0x%016llx",
                           (unsigned long long)ra);
            return ra;
        }
    }

    /* Fallback 2: LdrpInitializeThread. */
    fn = resolve_export_va(ntdll_view, spoof_hash_get(HASH_ID_LDRP_INITIALIZE_THREAD));
    if (fn) {
        uint64_t ra = find_and_validate_retaddr(fn, 0x100,
                                                ntdll_meta->text_va,
                                                ntdll_meta->text_size, 0);
        if (ra) {
            SPOOF_LOG_INFO("rtl_anchor: fallback to LdrpInitializeThread retaddr=0x%016llx",
                           (unsigned long long)ra);
            return ra;
        }
    }

    return 0;
}

/* ============================================================================
 *  Find retaddr for BaseThreadInitThunk
 * ============================================================================ */

static uint64_t find_btit_anchor(uint64_t k32_base,
                                 const module_metadata_t* k32_meta,
                                 const pe_view_t* k32_view) {
    /* Primary: BaseThreadInitThunk in kernel32. */
    uint64_t fn = resolve_export_va(k32_view, spoof_hash_base_thread_init_thunk());
    uint64_t ra = 0;
    if (fn) {
        ra = find_and_validate_retaddr(fn, 0x80,
                                       k32_meta->text_va,
                                       k32_meta->text_size, 0);
    }
    if (ra) {
        SPOOF_LOG_VERBOSE("btit_anchor: found in module base=0x%016llx",
                          (unsigned long long)k32_base);
        return ra;
    }

    /* Fallback: try kernelbase if different. */
    uint64_t kbase_base = peb_get_kernelbase_base();
    if (kbase_base && kbase_base != k32_base) {
        module_metadata_t kbase_meta;
        pe_view_t kbase_view;
        if (module_info_get_view(kbase_base, &kbase_meta, &kbase_view) == SPOOF_OK) {
            fn = resolve_export_va(&kbase_view, spoof_hash_base_thread_init_thunk());
            if (fn) {
                ra = find_and_validate_retaddr(fn, 0x80,
                                               kbase_meta.text_va,
                                               kbase_meta.text_size, 0);
                if (ra) {
                    SPOOF_LOG_INFO("btit_anchor: found in kernelbase base=0x%016llx",
                                   (unsigned long long)kbase_base);
                    return ra;
                }
            }
        }
    }
    return 0;
}

/* ============================================================================
 *  Find jmp [rbx] gadget
 * ============================================================================ */

static uint64_t find_jmp_rbx_any(const module_metadata_t* ntdll_meta,
                                 const module_metadata_t* k32_meta) {
    uint64_t addr = scan_jmp_rbx(ntdll_meta->text_va, ntdll_meta->text_size);
    if (addr) return addr;

    addr = scan_jmp_rbx(k32_meta->text_va, k32_meta->text_size);
    if (addr) return addr;

    return 0;
}

/* ============================================================================
 *  Find syscall; ret gadget
 * ============================================================================ */

static uint64_t find_syscall_ret_any(const module_metadata_t* ntdll_meta) {
    return scan_syscall_ret(ntdll_meta->text_va, ntdll_meta->text_size);
}

/* ============================================================================
 *  Public API — find_retaddr / find_gadget helpers
 * ============================================================================ */

uint64_t SPOOF_CALL gadget_finder_find_retaddr(uint64_t module_base,
                                               uint64_t export_hash,
                                               size_t   max_scan_bytes) {
    if (!module_base || !export_hash) return 0;

    module_metadata_t meta;
    pe_view_t view;
    if (module_info_get_view(module_base, &meta, &view) != SPOOF_OK) return 0;

    uint64_t fn = resolve_export_va(&view, export_hash);
    if (!fn) return 0;

    return find_and_validate_retaddr(fn, max_scan_bytes,
                                     meta.text_va, meta.text_size, 0);
}

uint64_t SPOOF_CALL gadget_finder_find_jmp_rbx(uint64_t module_base) {
    if (!module_base) return 0;
    module_metadata_t meta;
    if (module_info_get(module_base, &meta) != SPOOF_OK) return 0;
    return scan_jmp_rbx(meta.text_va, meta.text_size);
}

uint64_t SPOOF_CALL gadget_finder_find_syscall_ret(uint64_t module_base) {
    if (!module_base) return 0;
    module_metadata_t meta;
    if (module_info_get(module_base, &meta) != SPOOF_OK) return 0;
    return scan_syscall_ret(meta.text_va, meta.text_size);
}

/* ============================================================================
 *  Full pipeline
 * ============================================================================ */

spoof_status_t SPOOF_CALL gadget_finder_find_all(anchor_cache_entry_t* out) {
    if (!out) return SPOOF_ERR_INVALID_ARG;

    /* Zero the output first so partial failure leaves a clean invalid state. */
    for (size_t i = 0; i < sizeof(*out); i++) ((uint8_t*)out)[i] = 0;
    out->abi_version = SPOOF_ABI_VERSION;
    out->valid = 0;

    /* 1. Locate ntdll and kernel32/kernelbase via PEB. */
    uint64_t ntdll_base = peb_get_ntdll_base();
    if (!ntdll_base) {
        SPOOF_LOG_ERROR("gadget_finder: ntdll not found in PEB");
        return SPOOF_ERR_NO_NTDLL;
    }

    uint64_t k32_base = peb_get_kernel32_base();
    if (!k32_base) k32_base = peb_get_kernelbase_base();
    if (!k32_base) {
        SPOOF_LOG_ERROR("gadget_finder: no kernel32 or kernelbase in PEB");
        return SPOOF_ERR_NO_KERNEL32;
    }

    /* 2. Parse both modules. */
    module_metadata_t ntdll_meta, k32_meta;
    pe_view_t ntdll_view, k32_view;

    spoof_status_t st = module_info_get_view(ntdll_base, &ntdll_meta, &ntdll_view);
    if (st != SPOOF_OK) {
        SPOOF_LOG_ERROR("gadget_finder: failed to parse ntdll");
        return st;
    }
    st = module_info_get_view(k32_base, &k32_meta, &k32_view);
    if (st != SPOOF_OK) {
        SPOOF_LOG_ERROR("gadget_finder: failed to parse kernel32");
        return st;
    }

    /* 3. RtlUserThreadStart (or fallback) retaddr. */
    uint64_t retaddr_rtl = find_rtl_anchor(&ntdll_meta, &ntdll_view);
    if (!retaddr_rtl) {
        SPOOF_LOG_ERROR("gadget_finder: no RTL anchor found");
        return SPOOF_ERR_NO_RTL_ANCHOR;
    }

    /* 4. BaseThreadInitThunk retaddr. */
    uint64_t retaddr_base = find_btit_anchor(k32_base, &k32_meta, &k32_view);
    if (!retaddr_base) {
        SPOOF_LOG_ERROR("gadget_finder: no BTIT anchor found");
        return SPOOF_ERR_NO_BTIT_ANCHOR;
    }

    /* 5. jmp [rbx] gadget. */
    uint64_t jmp_rbx = find_jmp_rbx_any(&ntdll_meta, &k32_meta);
    if (!jmp_rbx) {
        SPOOF_LOG_ERROR("gadget_finder: no jmp [rbx] gadget found");
        return SPOOF_ERR_NO_JMP_RBX;
    }

    /* 6. syscall; ret gadget (optional). */
    uint64_t sys_ret = find_syscall_ret_any(&ntdll_meta);
    if (!sys_ret) {
        SPOOF_LOG_WARN("gadget_finder: syscall;ret gadget not found — "
                       "SYSCALL mode will be unavailable");
    }

    /* 7. Populate cache entry. */
    out->ntdll_base    = ntdll_base;
    out->kernel32_base = k32_base;
    out->ntdll_ts      = ntdll_meta.time_date_stamp;
    out->ntdll_soi     = ntdll_meta.size_of_image;
    out->kernel32_ts   = k32_meta.time_date_stamp;
    out->kernel32_soi  = k32_meta.size_of_image;

    out->retaddr_rtl_user_thread_start       = retaddr_rtl;
    out->retaddr_base_thread_init_thunk      = retaddr_base;
    out->jmp_rbx_gadget                      = jmp_rbx;
    out->syscall_ret_gadget                  = sys_ret;

    out->valid = 1;

    SPOOF_LOG_INFO("gadget_finder: OK — rtl=0x%016llx base=0x%016llx jmp_rbx=0x%016llx syscall=0x%016llx",
                   (unsigned long long)retaddr_rtl,
                   (unsigned long long)retaddr_base,
                   (unsigned long long)jmp_rbx,
                   (unsigned long long)sys_ret);
    return SPOOF_OK;
}

/* ============================================================================
 *  Debug dump
 * ============================================================================ */

void SPOOF_CALL gadget_finder_dump(const anchor_cache_entry_t* entry) {
    if (!entry) {
        SPOOF_LOG_FN("[spoof][gadget] <null>\n");
        return;
    }
    if (!entry->valid) {
        SPOOF_LOG_FN("[spoof][gadget] INVALID (abi=%u)\n",
                     entry->abi_version);
        return;
    }
    SPOOF_LOG_FN("[spoof][gadget] anchors (valid, abi=%u):\n", entry->abi_version);
    SPOOF_LOG_FN("  ntdll_base    = 0x%016llx (ts=0x%08x soi=0x%08x)\n",
                 (unsigned long long)entry->ntdll_base,
                 entry->ntdll_ts, entry->ntdll_soi);
    SPOOF_LOG_FN("  kernel32_base = 0x%016llx (ts=0x%08x soi=0x%08x)\n",
                 (unsigned long long)entry->kernel32_base,
                 entry->kernel32_ts, entry->kernel32_soi);
    SPOOF_LOG_FN("  retaddr_rtl   = 0x%016llx\n",
                 (unsigned long long)entry->retaddr_rtl_user_thread_start);
    SPOOF_LOG_FN("  retaddr_base  = 0x%016llx\n",
                 (unsigned long long)entry->retaddr_base_thread_init_thunk);
    SPOOF_LOG_FN("  jmp_rbx       = 0x%016llx\n",
                 (unsigned long long)entry->jmp_rbx_gadget);
    SPOOF_LOG_FN("  syscall_ret   = 0x%016llx\n",
                 (unsigned long long)entry->syscall_ret_gadget);
}
