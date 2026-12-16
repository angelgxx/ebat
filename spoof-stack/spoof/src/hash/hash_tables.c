#include <stackspoof/hash_tables.h>
#include <stackspoof/spoof_config.h>
#include <string.h>

/* ============================================================================
 *  Atomic helpers (portable, no Windows SDK)
 *
 *  We use GCC/Clang __atomic builtins. On MSVC, this file requires the
 *  MSVC-specific <intrin.h> or fallback to Interlocked* — but our primary
 *  targets are GCC/Clang (see spoof_types.h platform check).
 * ============================================================================ */

#if defined(__GNUC__) || defined(__clang__)
#  define SPOOF_LOAD_ACQUIRE(p)      __atomic_load_n((p), __ATOMIC_ACQUIRE)
#  define SPOOF_STORE_RELEASE(p, v)  __atomic_store_n((p), (v), __ATOMIC_RELEASE)
#  define SPOOF_CAS(p, e, d)         __atomic_compare_exchange_n((p), (e), (d), 0, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)
#else
#  include <intrin.h>
#  define SPOOF_LOAD_ACQUIRE(p)      (*(volatile int*)(p))
#  define SPOOF_STORE_RELEASE(p, v)  (*(volatile int*)(p) = (v))
#  define SPOOF_CAS(p, e, d)         (_InterlockedCompareExchange((long*)(p), (long)(d), (long)*(e)) == (long)*(e))
#endif

/* ============================================================================
 *  Global state
 * ============================================================================ */

/* 0 = uninitialized, 1 = ready, 2 = initializing */
static volatile int g_hashes_ready = 0;

static uint64_t g_hashes[HASH_ID_COUNT];

/* ============================================================================
 *  Static string table
 *
 *  These are the source-of-truth strings. They are hashed once during
 *  spoof_hash_init() and the results are stored in g_hashes[].
 *
 *  IMPORTANT: if you add a new HASH_ID_* to hash_tables.h, you MUST add
 *  a corresponding entry here, and update HASH_ID_COUNT. Otherwise the
 *  array will have a hole and spoof_hash_get() will return 0 for it.
 * ============================================================================ */

static const char* const g_hash_strings[HASH_ID_COUNT] = {
    /* ---- module names ---- */
    [HASH_ID_NTDLL]        = "ntdll.dll",
    [HASH_ID_KERNEL32]     = "kernel32.dll",
    [HASH_ID_KERNELBASE]   = "kernelbase.dll",
    [HASH_ID_KERNELBASE_DLL] = "kernelbase.dll",

    /* ---- ntdll exports ---- */
    [HASH_ID_RTL_USER_THREAD_START]   = "RtlUserThreadStart",
    [HASH_ID_RTL_CREATE_USER_THREAD]  = "RtlCreateUserThread",
    [HASH_ID_RTL_EXIT_USER_THREAD]    = "RtlExitUserThread",
    [HASH_ID_LDR_INITIALIZE_THUNK]    = "LdrInitializeThunk",
    [HASH_ID_LDRP_INITIALIZE_THREAD]  = "LdrpInitializeThread",
    [HASH_ID_NT_ALLOCATE_VIRTUAL_MEMORY] = "NtAllocateVirtualMemory",
    [HASH_ID_NT_PROTECT_VIRTUAL_MEMORY]  = "NtProtectVirtualMemory",
    [HASH_ID_NT_FREE_VIRTUAL_MEMORY]     = "NtFreeVirtualMemory",
    [HASH_ID_NT_CREATE_THREAD_EX]        = "NtCreateThreadEx",
    [HASH_ID_NT_CLOSE]                   = "NtClose",
    [HASH_ID_NT_OPEN_PROCESS]            = "NtOpenProcess",
    [HASH_ID_RTL_CAPTURE_STACK_BACK_TRACE] = "RtlCaptureStackBackTrace",

    /* ---- kernel32 / kernelbase exports ---- */
    [HASH_ID_BASE_THREAD_INIT_THUNK] = "BaseThreadInitThunk",
    [HASH_ID_LOAD_LIBRARY_A]         = "LoadLibraryA",
    [HASH_ID_LOAD_LIBRARY_W]         = "LoadLibraryW",
    [HASH_ID_GET_PROC_ADDRESS]       = "GetProcAddress",
    [HASH_ID_VIRTUAL_ALLOC]          = "VirtualAlloc",
    [HASH_ID_VIRTUAL_PROTECT]        = "VirtualProtect",
    [HASH_ID_VIRTUAL_FREE]           = "VirtualFree",

    /* ---- byte-pattern fingerprints: no string entry, hashed below ---- */
    [HASH_ID_PAT_JMP_RBX]        = NULL,
    [HASH_ID_PAT_CALL_RBX]       = NULL,
    [HASH_ID_PAT_SYSCALL_RET]    = NULL,
    [HASH_ID_PAT_RET]            = NULL,
    [HASH_ID_PAT_ADD_RSP_08_RET] = NULL,
    [HASH_ID_PAT_ADD_RSP_10_RET] = NULL,
    [HASH_ID_PAT_ADD_RSP_18_RET] = NULL,
    [HASH_ID_PAT_ADD_RSP_20_RET] = NULL,
    [HASH_ID_PAT_ADD_RSP_28_RET] = NULL,
    [HASH_ID_PAT_ADD_RSP_30_RET] = NULL,
    [HASH_ID_PAT_ADD_RSP_38_RET] = NULL,
    [HASH_ID_PAT_ADD_RSP_48_RET] = NULL,
};

/* ============================================================================
 *  Static byte-pattern table
 *
 *  Each pattern has: bytes (up to 8), mask (up to 8), length.
 *  Stored as a struct array for cache-friendly access.
 * ============================================================================ */

typedef struct {
    uint8_t bytes[8];
    uint8_t mask[8];
    uint8_t len;
} pattern_entry_t;

static const pattern_entry_t g_patterns[] = {
    [HASH_ID_PAT_JMP_RBX]        = { .bytes = {0xFF, 0x23},                 .mask = {0xFF, 0xFF},                 .len = 2 },
    [HASH_ID_PAT_CALL_RBX]       = { .bytes = {0xFF, 0x13},                 .mask = {0xFF, 0xFF},                 .len = 2 },
    [HASH_ID_PAT_SYSCALL_RET]    = { .bytes = {0x0F, 0x05, 0xC3},           .mask = {0xFF, 0xFF, 0xFF},           .len = 3 },
    [HASH_ID_PAT_RET]            = { .bytes = {0xC3},                        .mask = {0xFF},                        .len = 1 },
    [HASH_ID_PAT_ADD_RSP_08_RET] = { .bytes = {0x48, 0x83, 0xC4, 0x08, 0xC3}, .mask = {0xFF, 0xFF, 0xFF, 0xFF, 0xFF}, .len = 5 },
    [HASH_ID_PAT_ADD_RSP_10_RET] = { .bytes = {0x48, 0x83, 0xC4, 0x10, 0xC3}, .mask = {0xFF, 0xFF, 0xFF, 0xFF, 0xFF}, .len = 5 },
    [HASH_ID_PAT_ADD_RSP_18_RET] = { .bytes = {0x48, 0x83, 0xC4, 0x18, 0xC3}, .mask = {0xFF, 0xFF, 0xFF, 0xFF, 0xFF}, .len = 5 },
    [HASH_ID_PAT_ADD_RSP_20_RET] = { .bytes = {0x48, 0x83, 0xC4, 0x20, 0xC3}, .mask = {0xFF, 0xFF, 0xFF, 0xFF, 0xFF}, .len = 5 },
    [HASH_ID_PAT_ADD_RSP_28_RET] = { .bytes = {0x48, 0x83, 0xC4, 0x28, 0xC3}, .mask = {0xFF, 0xFF, 0xFF, 0xFF, 0xFF}, .len = 5 },
    [HASH_ID_PAT_ADD_RSP_30_RET] = { .bytes = {0x48, 0x83, 0xC4, 0x30, 0xC3}, .mask = {0xFF, 0xFF, 0xFF, 0xFF, 0xFF}, .len = 5 },
    [HASH_ID_PAT_ADD_RSP_38_RET] = { .bytes = {0x48, 0x83, 0xC4, 0x38, 0xC3}, .mask = {0xFF, 0xFF, 0xFF, 0xFF, 0xFF}, .len = 5 },
    [HASH_ID_PAT_ADD_RSP_48_RET] = { .bytes = {0x48, 0x83, 0xC4, 0x48, 0xC3}, .mask = {0xFF, 0xFF, 0xFF, 0xFF, 0xFF}, .len = 5 },
};

/* Number of patterns actually stored (up to HASH_ID_COUNT entries,
 * some may be zero-initialized if the ID list grows). */
#define PATTERN_TABLE_SIZE (sizeof(g_patterns) / sizeof(g_patterns[0]))

/* ============================================================================
 *  Anchor spec table
 * ============================================================================ */

static const anchor_spec_ex_t g_anchor_table[] = {
    /* ---- priority 0: the golden path — RtlUserThreadStart calls
     *                  BaseThreadInitThunk directly (E8 rel32) ---- */
    {
        .kind            = SPOOF_ANCHOR_RETADDR,
        .export_hash_id  = HASH_ID_RTL_USER_THREAD_START,
        .pattern_hash_id = HASH_ID_PAT_JMP_RBX,   /* placeholder: replaced by scan */
        .ret_offset      = 0,                      /* filled by finder based on scan */
        .module          = SPOOF_MODULE_NTDLL,
        .priority        = 0,
    },

    /* ---- priority 1: fallback — LdrInitializeThunk ---- */
    {
        .kind            = SPOOF_ANCHOR_RETADDR,
        .export_hash_id  = HASH_ID_LDR_INITIALIZE_THUNK,
        .pattern_hash_id = HASH_ID_PAT_JMP_RBX,
        .ret_offset      = 0,
        .module          = SPOOF_MODULE_NTDLL,
        .priority        = 1,
    },

    /* ---- priority 2: LdrpInitializeThread ---- */
    {
        .kind            = SPOOF_ANCHOR_RETADDR,
        .export_hash_id  = HASH_ID_LDRP_INITIALIZE_THREAD,
        .pattern_hash_id = HASH_ID_PAT_JMP_RBX,
        .ret_offset      = 0,
        .module          = SPOOF_MODULE_NTDLL,
        .priority        = 2,
    },

    /* ---- BaseThreadInitThunk — usually in kernel32 or kernelbase ---- */
    {
        .kind            = SPOOF_ANCHOR_RETADDR,
        .export_hash_id  = HASH_ID_BASE_THREAD_INIT_THUNK,
        .pattern_hash_id = HASH_ID_PAT_JMP_RBX,
        .ret_offset      = 0,
        .module          = SPOOF_MODULE_KERNEL32,
        .priority        = 3,
    },

    /* ---- jmp [rbx] gadget itself, as a standalone anchor ---- */
    {
        .kind            = SPOOF_ANCHOR_GADGET,
        .export_hash_id  = (spoof_hash_id_t)0,  /* no export; scan .text */
        .pattern_hash_id = HASH_ID_PAT_JMP_RBX,
        .ret_offset      = 0,
        .module          = SPOOF_MODULE_NTDLL,
        .priority        = 4,
    },

    /* ---- syscall; ret gadget ---- */
    {
        .kind            = SPOOF_ANCHOR_GADGET,
        .export_hash_id  = (spoof_hash_id_t)0,
        .pattern_hash_id = HASH_ID_PAT_SYSCALL_RET,
        .ret_offset      = 0,
        .module          = SPOOF_MODULE_NTDLL,
        .priority        = 5,
    },

    /* ---- sentinel ---- */
    {
        .kind            = (spoof_anchor_kind_t)-1,
        .export_hash_id  = (spoof_hash_id_t)0,
        .pattern_hash_id = (spoof_hash_id_t)0,
        .ret_offset      = 0,
        .module          = 0,
        .priority        = 0xFF,
    },
};

#define ANCHOR_TABLE_SIZE (sizeof(g_anchor_table) / sizeof(g_anchor_table[0]) - 1)

/* ============================================================================
 *  spoof_hash_init
 * ============================================================================ */

spoof_status_t SPOOF_CALL spoof_hash_init(void) {
    int state = SPOOF_LOAD_ACQUIRE(&g_hashes_ready);
    if (state == 1) {
        SPOOF_LOG_VERBOSE("hash_init: already ready");
        return SPOOF_OK;
    }
    if (state == 2) {
        /* Another thread is initializing. Spin briefly. */
        for (int i = 0; i < 1000000; i++) {
            if (SPOOF_LOAD_ACQUIRE(&g_hashes_ready) == 1) return SPOOF_OK;
        }
        SPOOF_LOG_ERROR("hash_init: spin timeout waiting for initializer");
        return SPOOF_ERR_CACHE_LOCK;
    }

    /* Try to transition 0 -> 2 */
    int expected = 0;
    if (!SPOOF_CAS(&g_hashes_ready, &expected, 2)) {
        /* Lost the race. Wait for winner. */
        while (SPOOF_LOAD_ACQUIRE(&g_hashes_ready) != 1) { /* spin */ }
        return SPOOF_OK;
    }

    /* We won the race — populate the table. */
    for (size_t i = 0; i < HASH_ID_COUNT; i++) {
        const char* s = g_hash_strings[i];
        if (s) {
#if defined(__GNUC__) || defined(__clang__)
            g_hashes[i] = SPOOF_HASH_CT(s);
#else
            g_hashes[i] = sphinx_hash_ascii(s);
#endif
        } else {
            /* Pattern ID — use CRC32C of the pattern bytes. */
            if (i < PATTERN_TABLE_SIZE) {
                g_hashes[i] = (uint64_t)sphinx_hash_crc32c(
                    g_patterns[i].bytes, g_patterns[i].len);
            } else {
                g_hashes[i] = 0;
            }
        }
    }

    SPOOF_STORE_RELEASE(&g_hashes_ready, 1);
    SPOOF_LOG_INFO("hash_init: %zu entries populated", (size_t)HASH_ID_COUNT);
    return SPOOF_OK;
}

int SPOOF_CALL spoof_hash_is_ready(void) {
    return SPOOF_LOAD_ACQUIRE(&g_hashes_ready) == 1 ? 1 : 0;
}

/* ============================================================================
 *  Lookup
 * ============================================================================ */

uint64_t SPOOF_CALL spoof_hash_get(spoof_hash_id_t id) {
    if ((size_t)id >= (size_t)HASH_ID_COUNT) return 0;
    if (SPOOF_LOAD_ACQUIRE(&g_hashes_ready) != 1) {
        /* Lazy init on first access. */
        if (spoof_hash_init() != SPOOF_OK) return 0;
    }
    return g_hashes[id];
}

spoof_status_t SPOOF_CALL spoof_hash_get_pattern(
    spoof_hash_id_t id,
    const uint8_t** out_bytes,
    size_t*         out_len)
{
    if ((size_t)id >= PATTERN_TABLE_SIZE) return SPOOF_ERR_INVALID_ARG;
    if (g_patterns[id].len == 0) return SPOOF_ERR_INVALID_ARG;  /* not a pattern */
    if (out_bytes) *out_bytes = g_patterns[id].bytes;
    if (out_len)   *out_len   = g_patterns[id].len;
    return SPOOF_OK;
}

spoof_status_t SPOOF_CALL spoof_hash_get_pattern_mask(
    spoof_hash_id_t id,
    const uint8_t** out_mask,
    size_t*         out_len)
{
    if ((size_t)id >= PATTERN_TABLE_SIZE) return SPOOF_ERR_INVALID_ARG;
    if (g_patterns[id].len == 0) return SPOOF_ERR_INVALID_ARG;
    if (out_mask) *out_mask = g_patterns[id].mask;
    if (out_len)  *out_len  = g_patterns[id].len;
    return SPOOF_OK;
}

/* ============================================================================
 *  Anchor table accessors
 * ============================================================================ */

const anchor_spec_ex_t* SPOOF_CALL spoof_anchor_table(void) {
    return g_anchor_table;
}

size_t SPOOF_CALL spoof_anchor_count(void) {
    return ANCHOR_TABLE_SIZE;
}

/* ============================================================================
 *  Debug dump
 * ============================================================================ */

void SPOOF_CALL spoof_hash_dump(void) {
    if (!spoof_hash_is_ready()) {
        SPOOF_LOG_WARN("hash_dump: tables not initialized");
        return;
    }
    SPOOF_LOG_FN("[spoof][dump] hash table (%zu entries):\n", (size_t)HASH_ID_COUNT);
    for (size_t i = 0; i < HASH_ID_COUNT; i++) {
        const char* name = g_hash_strings[i];
        SPOOF_LOG_FN("  id=%-4zu  hash=0x%016llx  %s\n",
                     i, (unsigned long long)g_hashes[i],
                     name ? name : "<pattern>");
    }
}
