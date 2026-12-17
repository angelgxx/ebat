#include <stackspoof/stackspoof.h>
#include <stackspoof/spoof_config.h>
#include <stackspoof/peb_walk.h>
#include <stackspoof/module_info.h>
#include <stackspoof/gadget_finder.h>
#include <stackspoof/anchor_cache.h>
#include <stackspoof/hash_tables.h>


/* Set to 1 after a successful spoof_engine_init(). Atomic. */
static volatile int g_engine_ready = 0;

/* Last status returned by spoof_engine_init(). Atomic read/write. */
static volatile int g_last_status = SPOOF_OK;

/* Saved copy of init params — used by spoof_engine_reinit(). */
static spoof_init_params_t g_init_params;
static int                 g_init_params_valid = 0;

/* Spin lock guarding the "init in progress" state — prevents two threads
 * from running discovery simultaneously. */
static volatile int g_init_lock = 0;

/* ============================================================================
 *  Atomic helpers (same as anchor_cache.c / hash_tables.c)
 * ============================================================================ */

#if defined(__GNUC__) || defined(__clang__)
#  define ATOMIC_LOAD(p)        __atomic_load_n((p), __ATOMIC_ACQUIRE)
#  define ATOMIC_STORE(p, v)    __atomic_store_n((p), (v), __ATOMIC_RELEASE)
#  define ATOMIC_CAS(p, e, d)   __atomic_compare_exchange_n((p), (e), (d), 0, \
                                                             __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)
#  define ATOMIC_EXCHANGE(p, v) __atomic_exchange_n((p), (v), __ATOMIC_ACQ_REL)
#  define CPU_PAUSE()           __asm__ volatile("pause" ::: "memory")
#else
#  include <intrin.h>
#  define ATOMIC_LOAD(p)        (*(volatile int*)(p))
#  define ATOMIC_STORE(p, v)    (*(volatile int*)(p) = (v))
#  define ATOMIC_CAS(p, e, d)   (_InterlockedCompareExchange((long*)(p), (long)(d), (long)*(e)) == (long)*(e))
#  define ATOMIC_EXCHANGE(p, v) _InterlockedExchange((long*)(p), (long)(v))
#  define CPU_PAUSE()           _mm_pause()
#endif

/* ============================================================================
 *  Internal: acquire/release the init spin lock
 * ============================================================================ */

static int init_lock_acquire(void) {
    int spins = 0;
    while (ATOMIC_EXCHANGE(&g_init_lock, 1) != 0) {
        CPU_PAUSE();
        if (++spins > 10000000) {
            /* ~10 million pauses — this is many seconds of spinning.
             * Something is very wrong if we get here. */
            return 0;
        }
    }
    return 1;
}

static void init_lock_release(void) {
    ATOMIC_STORE(&g_init_lock, 0);
}

/* ============================================================================
 *  Internal: validate spoof_init_params_t
 * ============================================================================ */

static spoof_status_t validate_init_params(const spoof_init_params_t* p) {
    if (!p) return SPOOF_OK;  /* NULL = defaults, valid */

    if (p->struct_size != sizeof(spoof_init_params_t)) {
        SPOOF_LOG_ERROR("init: struct_size mismatch (got %u, expected %zu)",
                        p->struct_size, sizeof(spoof_init_params_t));
        return SPOOF_ERR_INVALID_ARG;
    }

    /* If user provided a fake_stack_buffer, must also provide size. */
    if (p->fake_stack_buffer && p->fake_stack_size < SPOOF_FAKE_STACK_MAX_USE) {
        SPOOF_LOG_ERROR("init: fake_stack_buffer too small (size=%zu, min=%u)",
                        p->fake_stack_size, (unsigned)SPOOF_FAKE_STACK_MAX_USE);
        return SPOOF_ERR_INVALID_ARG;
    }

    /* If user provided a fake_stack_size without buffer, it's a user mistake
     * but we tolerate it (buffer is thread-local default). */
    return SPOOF_OK;
}

/* ============================================================================
 *  Internal: the discovery + cache pipeline
 * ============================================================================ */

static spoof_status_t run_discovery(void) {
    SPOOF_LOG_INFO("init: running anchor discovery");

    anchor_cache_entry_t entry;
    spoof_status_t st = gadget_finder_find_all(&entry);
    if (st != SPOOF_OK) {
        SPOOF_LOG_ERROR("init: discovery failed with status 0x%x", (int)st);
        return st;
    }

    st = anchor_cache_set(&entry);
    if (st != SPOOF_OK) {
        SPOOF_LOG_ERROR("init: cache_set failed with status 0x%x", (int)st);
        return st;
    }

    SPOOF_LOG_INFO("init: discovery complete, anchors cached");
    return SPOOF_OK;
}

/* ============================================================================
 *  spoof_engine_init
 * ============================================================================ */

spoof_status_t SPOOF_CALL spoof_engine_init(const spoof_init_params_t* params) {
    /* ---- 1. Validate params ---- */
    spoof_status_t st = validate_init_params(params);
    if (st != SPOOF_OK) {
        ATOMIC_STORE(&g_last_status, (int)st);
        return st;
    }

    /* ---- 2. Save params for reinit() ---- */
    if (params) {
        /* Copy only the fields we understand. Since struct_size was verified
         * to match sizeof(spoof_init_params_t), full copy is safe. */
        g_init_params = *params;
        g_init_params_valid = 1;
    } else if (!g_init_params_valid) {
        /* NULL was passed and we have no saved params — synthesize defaults. */
        for (size_t i = 0; i < sizeof(g_init_params); i++)
            ((uint8_t*)&g_init_params)[i] = 0;
        g_init_params.struct_size = sizeof(spoof_init_params_t);
        g_init_params_valid = 1;
    }

    /* ---- 3. Fast path: cache is valid and still matches current modules ---- */
    if (anchor_cache_matches_current()) {
        SPOOF_LOG_VERBOSE("init: cache hit, no re-discovery needed");
        ATOMIC_STORE(&g_engine_ready, 1);
        ATOMIC_STORE(&g_last_status, SPOOF_OK);
        return SPOOF_OK;
    }

    /* ---- 4. Cache miss — run discovery under spin lock ---- */
    if (!init_lock_acquire()) {
        SPOOF_LOG_ERROR("init: could not acquire init lock (deadlock?)");
        ATOMIC_STORE(&g_last_status, SPOOF_ERR_CACHE_LOCK);
        return SPOOF_ERR_CACHE_LOCK;
    }

    /* Double-check after acquiring the lock: another thread might have
     * finished discovery while we waited. */
    if (anchor_cache_matches_current()) {
        init_lock_release();
        SPOOF_LOG_VERBOSE("init: cache hit after lock wait");
        ATOMIC_STORE(&g_engine_ready, 1);
        ATOMIC_STORE(&g_last_status, SPOOF_OK);
        return SPOOF_OK;
    }

    st = run_discovery();
    init_lock_release();

    ATOMIC_STORE(&g_last_status, (int)st);
    if (st == SPOOF_OK) {
        ATOMIC_STORE(&g_engine_ready, 1);
    }
    return st;
}

/* ============================================================================
 *  spoof_engine_reinit
 * ============================================================================ */

spoof_status_t SPOOF_CALL spoof_engine_reinit(void) {
    SPOOF_LOG_INFO("reinit: forcing full discovery");
    anchor_cache_invalidate();

    if (!g_init_params_valid) {
        /* reinit called before any init — behave as init with defaults. */
        return spoof_engine_init(NULL);
    }
    return spoof_engine_init(&g_init_params);
}

/* ============================================================================
 *  spoof_engine_shutdown
 * ============================================================================ */

void SPOOF_CALL spoof_engine_shutdown(void) {
    SPOOF_LOG_INFO("shutdown: releasing resources");
    anchor_cache_invalidate();
    anchor_cache_shutdown();
    ATOMIC_STORE(&g_engine_ready, 0);
    /* Do not clear g_last_status — let callers inspect what happened last. */
}

/* ============================================================================
 *  spoof_engine_is_ready
 * ============================================================================ */

int SPOOF_CALL spoof_engine_is_ready(void) {
    if (!ATOMIC_LOAD(&g_engine_ready)) return 0;
    if (!anchor_cache_is_valid()) return 0;
    return 1;
}

/* ============================================================================
 *  spoof_engine_get_status
 * ============================================================================ */

spoof_status_t SPOOF_CALL spoof_engine_get_status(void) {
    return (spoof_status_t)ATOMIC_LOAD(&g_last_status);
}

/* ============================================================================
 *  spoof_debug_dump_anchors
 * ============================================================================ */

spoof_status_t SPOOF_CALL spoof_debug_dump_anchors(void) {
    if (!anchor_cache_is_valid()) {
        SPOOF_LOG_FN("[spoof][debug] anchors not initialized\n");
        return SPOOF_ERR_NO_ANCHOR;
    }
    anchor_cache_dump();
    return SPOOF_OK;
}

/* ============================================================================
 *  spoof_get_anchor_info
 * ============================================================================ */

spoof_status_t SPOOF_CALL spoof_get_anchor_info(anchor_cache_entry_t* out) {
    if (!out) return SPOOF_ERR_INVALID_ARG;
    return anchor_cache_get(out);
}

/* ============================================================================
 *  Version helpers
 * ============================================================================ */

const char* SPOOF_CALL spoof_engine_version_string(void) {
    return SPOOF_ENGINE_VERSION_STRING;
}

uint32_t SPOOF_CALL spoof_engine_abi_version(void) {
    return SPOOF_ABI_VERSION;
}
