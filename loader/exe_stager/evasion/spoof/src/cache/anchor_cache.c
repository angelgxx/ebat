#include <stackspoof/anchor_cache.h>
#include <stackspoof/peb_walk.h>
#include <stackspoof/module_info.h>
#include <stackspoof/spoof_config.h>

/* ============================================================================
 *  Atomic helpers
 *
 *  Same as hash_tables.c — use GCC/Clang __atomic builtins. MSVC uses
 *  intrinsics. This file assumes the same platform detection as
 *  spoof_types.h.
 * ============================================================================ */

#if defined(__GNUC__) || defined(__clang__)
#  define CACHE_LOCK_ACQUIRE(l)     do { \
        while (__atomic_exchange_n((l), 1, __ATOMIC_ACQUIRE) != 0) { \
            __asm__ volatile("pause" ::: "memory"); \
        } \
    } while (0)
#  define CACHE_LOCK_RELEASE(l)     __atomic_store_n((l), 0, __ATOMIC_RELEASE)
#  define CACHE_LOAD_ACQUIRE(p)     __atomic_load_n((p), __ATOMIC_ACQUIRE)
#  define CACHE_STORE_RELEASE(p,v)  __atomic_store_n((p), (v), __ATOMIC_RELEASE)
#else
#  include <intrin.h>
#  define CACHE_LOCK_ACQUIRE(l)     while (_InterlockedExchange((long*)(l), 1) != 0) { _mm_pause(); }
#  define CACHE_LOCK_RELEASE(l)     _InterlockedExchange((long*)(l), 0)
#  define CACHE_LOAD_ACQUIRE(p)     (*(volatile int*)(p))
#  define CACHE_STORE_RELEASE(p,v)  (*(volatile int*)(p) = (v))
#endif

/* ============================================================================
 *  Global state
 * ============================================================================ */

static anchor_cache_entry_t g_cache;
static volatile int         g_cache_lock  = 0;  /* 0 = free, 1 = held */
static volatile int         g_cache_inited = 0;

/* ============================================================================
 *  Lifecycle
 * ============================================================================ */

spoof_status_t SPOOF_CALL anchor_cache_init(void) {
    int expected = 0;
#if defined(__GNUC__) || defined(__clang__)
    if (__atomic_compare_exchange_n(&g_cache_inited, &expected, 1, 0,
                                    __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) {
        /* We won the race — initialize. */
        for (size_t i = 0; i < sizeof(g_cache); i++)
            ((uint8_t*)&g_cache)[i] = 0;
        SPOOF_LOG_VERBOSE("anchor_cache: initialized");
    }
    /* else: someone else already initialized */
#else
    if (_InterlockedCompareExchange((long*)&g_cache_inited, 1, 0) == 0) {
        for (size_t i = 0; i < sizeof(g_cache); i++)
            ((uint8_t*)&g_cache)[i] = 0;
    }
#endif
    return SPOOF_OK;
}

void SPOOF_CALL anchor_cache_shutdown(void) {
    /* Nothing dynamic to release. Zero the cache just in case. */
    CACHE_LOCK_ACQUIRE(&g_cache_lock);
    for (size_t i = 0; i < sizeof(g_cache); i++)
        ((uint8_t*)&g_cache)[i] = 0;
    CACHE_LOCK_RELEASE(&g_cache_lock);
    SPOOF_LOG_VERBOSE("anchor_cache: shutdown");
}

/* ============================================================================
 *  Get / set / invalidate
 * ============================================================================ */

spoof_status_t SPOOF_CALL anchor_cache_get(anchor_cache_entry_t* out) {
    if (!out) return SPOOF_ERR_INVALID_ARG;
    if (!CACHE_LOAD_ACQUIRE(&g_cache_inited)) {
        anchor_cache_init();
    }

    CACHE_LOCK_ACQUIRE(&g_cache_lock);
    int valid = g_cache.valid;
    if (valid) {
        /* Copy under lock. */
        for (size_t i = 0; i < sizeof(*out); i++)
            ((uint8_t*)out)[i] = ((uint8_t*)&g_cache)[i];
    } else {
        for (size_t i = 0; i < sizeof(*out); i++)
            ((uint8_t*)out)[i] = 0;
    }
    CACHE_LOCK_RELEASE(&g_cache_lock);

    return valid ? SPOOF_OK : SPOOF_ERR_NO_ANCHOR;
}

spoof_status_t SPOOF_CALL anchor_cache_set(const anchor_cache_entry_t* in) {
    if (!in) return SPOOF_ERR_INVALID_ARG;
    if (!CACHE_LOAD_ACQUIRE(&g_cache_inited)) {
        anchor_cache_init();
    }

    /* Reject entries with mismatched ABI — they would not work with the
     * proxy anyway. */
    if (in->abi_version != SPOOF_ABI_VERSION) {
        SPOOF_LOG_ERROR("anchor_cache: ABI mismatch — entry has %u, expected %u",
                        in->abi_version, (unsigned)SPOOF_ABI_VERSION);
        return SPOOF_ERR_VALIDATION;
    }

    CACHE_LOCK_ACQUIRE(&g_cache_lock);
    for (size_t i = 0; i < sizeof(g_cache); i++)
        ((uint8_t*)&g_cache)[i] = ((const uint8_t*)in)[i];
    CACHE_LOCK_RELEASE(&g_cache_lock);

    SPOOF_LOG_VERBOSE("anchor_cache: stored entry (valid=%u, abi=%u)",
                      in->valid, in->abi_version);
    return SPOOF_OK;
}

void SPOOF_CALL anchor_cache_invalidate(void) {
    if (!CACHE_LOAD_ACQUIRE(&g_cache_inited)) {
        anchor_cache_init();
    }
    CACHE_LOCK_ACQUIRE(&g_cache_lock);
    for (size_t i = 0; i < sizeof(g_cache); i++)
        ((uint8_t*)&g_cache)[i] = 0;
    CACHE_LOCK_RELEASE(&g_cache_lock);
    SPOOF_LOG_VERBOSE("anchor_cache: invalidated");
}

int SPOOF_CALL anchor_cache_is_valid(void) {
    if (!CACHE_LOAD_ACQUIRE(&g_cache_inited)) {
        return 0;
    }
    CACHE_LOCK_ACQUIRE(&g_cache_lock);
    int v = g_cache.valid;
    CACHE_LOCK_RELEASE(&g_cache_lock);
    return v;
}

/* ============================================================================
 *  Key matching
 * ============================================================================ */

int SPOOF_CALL anchor_cache_matches_current(void) {
    /* Step 1: load the cached entry under lock. */
    anchor_cache_entry_t cached;
    if (anchor_cache_get(&cached) != SPOOF_OK) {
        /* No valid cache — nothing to match against. */
        return 0;
    }

    /* Step 2: fetch current ntdll and kernel32 metadata via PEB. */
    uint64_t ntdll_base = peb_get_ntdll_base();
    if (!ntdll_base) return 0;

    uint64_t k32_base = peb_get_kernel32_base();
    if (!k32_base) k32_base = peb_get_kernelbase_base();
    if (!k32_base) return 0;

    module_metadata_t ntdll_meta, k32_meta;
    if (module_info_get(ntdll_base, &ntdll_meta) != SPOOF_OK) return 0;
    if (module_info_get(k32_base, &k32_meta) != SPOOF_OK) return 0;

    /* Step 3: compare key components. */
    if (cached.ntdll_base    != ntdll_base)         return 0;
    if (cached.ntdll_ts      != ntdll_meta.time_date_stamp) return 0;
    if (cached.ntdll_soi     != ntdll_meta.size_of_image)   return 0;
    if (cached.kernel32_base != k32_base)           return 0;
    if (cached.kernel32_ts   != k32_meta.time_date_stamp)   return 0;
    if (cached.kernel32_soi  != k32_meta.size_of_image)     return 0;

    return 1;
}

/* ============================================================================
 *  Debug
 * ============================================================================ */

void SPOOF_CALL anchor_cache_dump(void) {
    if (!CACHE_LOAD_ACQUIRE(&g_cache_inited)) {
        SPOOF_LOG_FN("[spoof][cache] not initialized\n");
        return;
    }
    anchor_cache_entry_t e;
    if (anchor_cache_get(&e) != SPOOF_OK) {
        SPOOF_LOG_FN("[spoof][cache] <invalid / empty>\n");
        return;
    }
    SPOOF_LOG_FN("[spoof][cache] valid=1 abi=%u\n", e.abi_version);
    SPOOF_LOG_FN("  ntdll: base=0x%016llx ts=0x%08x soi=0x%08x\n",
                 (unsigned long long)e.ntdll_base, e.ntdll_ts, e.ntdll_soi);
    SPOOF_LOG_FN("  k32:   base=0x%016llx ts=0x%08x soi=0x%08x\n",
                 (unsigned long long)e.kernel32_base, e.kernel32_ts, e.kernel32_soi);
    SPOOF_LOG_FN("  anchors:\n");
    SPOOF_LOG_FN("    retaddr_rtl  = 0x%016llx\n",
                 (unsigned long long)e.retaddr_rtl_user_thread_start);
    SPOOF_LOG_FN("    retaddr_base = 0x%016llx\n",
                 (unsigned long long)e.retaddr_base_thread_init_thunk);
    SPOOF_LOG_FN("    jmp_rbx      = 0x%016llx\n",
                 (unsigned long long)e.jmp_rbx_gadget);
    SPOOF_LOG_FN("    syscall_ret  = 0x%016llx\n",
                 (unsigned long long)e.syscall_ret_gadget);
}
