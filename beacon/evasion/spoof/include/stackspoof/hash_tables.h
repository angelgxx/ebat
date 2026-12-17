#ifndef STACKSPOOF_HASH_TABLES_H
#define STACKSPOOF_HASH_TABLES_H

#include <stackspoof/spoof_types.h>
#include <stackspoof/sphinx_hash.h>

#ifdef __cplusplus
extern "C" {
#endif

/* ============================================================================
 *  Hash IDs
 *
 *  Stable identifiers for every hash the engine cares about. Use these
 *  with spoof_hash_get() instead of naming the strings directly.
 * ============================================================================ */

typedef enum spoof_hash_id {
    /* ---- module names ---- */
    HASH_ID_NTDLL           = 0,
    HASH_ID_KERNEL32,
    HASH_ID_KERNELBASE,
    HASH_ID_KERNELBASE_DLL,     /* alias, same as HASH_ID_KERNELBASE */

    /* ---- ntdll exports ---- */
    HASH_ID_RTL_USER_THREAD_START,
    HASH_ID_RTL_CREATE_USER_THREAD,
    HASH_ID_RTL_EXIT_USER_THREAD,
    HASH_ID_LDR_INITIALIZE_THUNK,
    HASH_ID_LDRP_INITIALIZE_THREAD,
    HASH_ID_NT_ALLOCATE_VIRTUAL_MEMORY,
    HASH_ID_NT_PROTECT_VIRTUAL_MEMORY,
    HASH_ID_NT_FREE_VIRTUAL_MEMORY,
    HASH_ID_NT_CREATE_THREAD_EX,
    HASH_ID_NT_CLOSE,
    HASH_ID_NT_OPEN_PROCESS,
    HASH_ID_RTL_CAPTURE_STACK_BACK_TRACE,

    /* ---- kernel32 / kernelbase exports ---- */
    HASH_ID_BASE_THREAD_INIT_THUNK,
    HASH_ID_LOAD_LIBRARY_A,
    HASH_ID_LOAD_LIBRARY_W,
    HASH_ID_GET_PROC_ADDRESS,
    HASH_ID_VIRTUAL_ALLOC,
    HASH_ID_VIRTUAL_PROTECT,
    HASH_ID_VIRTUAL_FREE,

    /* ---- byte-pattern fingerprints ---- */
    HASH_ID_PAT_JMP_RBX,             /* FF 23               */
    HASH_ID_PAT_CALL_RBX,            /* FF 13               */
    HASH_ID_PAT_SYSCALL_RET,         /* 0F 05 C3            */
    HASH_ID_PAT_RET,                 /* C3                  */
    HASH_ID_PAT_ADD_RSP_08_RET,      /* 48 83 C4 08 C3      */
    HASH_ID_PAT_ADD_RSP_10_RET,      /* 48 83 C4 10 C3      */
    HASH_ID_PAT_ADD_RSP_18_RET,      /* 48 83 C4 18 C3      */
    HASH_ID_PAT_ADD_RSP_20_RET,      /* 48 83 C4 20 C3      */
    HASH_ID_PAT_ADD_RSP_28_RET,      /* 48 83 C4 28 C3      */
    HASH_ID_PAT_ADD_RSP_30_RET,      /* 48 83 C4 30 C3      */
    HASH_ID_PAT_ADD_RSP_38_RET,      /* 48 83 C4 38 C3      */
    HASH_ID_PAT_ADD_RSP_48_RET,      /* 48 83 C4 48 C3      */

    /* ---- sentinel ---- */
    HASH_ID_COUNT,
} spoof_hash_id_t;

/* ============================================================================
 *  Initialization
 * ============================================================================ */

/**
 * spoof_hash_init — initialize all hash tables.
 *
 * Safe to call multiple times; idempotent. Uses a double-checked lock
 * (atomic flag) so concurrent callers are safe.
 *
 * The engine calls this from spoof_engine_init() before any lookup.
 * Direct callers should do the same.
 *
 * @return SPOOF_OK on success, SPOOF_ERR_CACHE_LOCK if the atomic init
 *         flag could not be set (should never happen).
 */
spoof_status_t SPOOF_CALL spoof_hash_init(void);

/**
 * spoof_hash_is_ready — check whether hash tables have been initialized.
 *
 * @return 1 if ready, 0 otherwise.
 */
int SPOOF_CALL spoof_hash_is_ready(void);

/* ============================================================================
 *  Lookup
 * ============================================================================ */

/**
 * spoof_hash_get — return the 64-bit hash for the given ID.
 *
 * @param id  One of spoof_hash_id_t. Must be < HASH_ID_COUNT.
 *
 * @return Hash value, or 0 if id is out of range or tables not yet
 *         initialized (caller should treat 0 as "retry after init").
 */
uint64_t SPOOF_CALL spoof_hash_get(spoof_hash_id_t id);

/**
 * spoof_hash_get_pattern — return the raw bytes and length for a pattern ID.
 *
 * Unlike spoof_hash_get (which returns a CRC32C fingerprint for matching),
 * this returns the actual byte pattern and its length, for use by
 * memory_scanner when scanning .text.
 *
 * @param id         One of HASH_ID_PAT_*.
 * @param out_bytes  Optional. If non-NULL, receives pointer to pattern bytes
 *                   (static storage — valid for lifetime of process).
 * @param out_len    Optional. If non-NULL, receives pattern length (1..8).
 *
 * @return SPOOF_OK on success, SPOOF_ERR_INVALID_ARG if id is not a pattern.
 */
spoof_status_t SPOOF_CALL spoof_hash_get_pattern(
    spoof_hash_id_t id,
    const uint8_t** out_bytes,
    size_t*         out_len
);

/**
 * spoof_hash_get_pattern_mask — return the mask (FF/00) for a pattern ID.
 *
 * The mask has the same length as the pattern: 0xFF means "this byte must
 * match exactly", 0x00 means "wildcard (don't care)". Most patterns have
 * all-FF masks, but variable-length encodings (e.g. `add rsp, imm8`) may
 * use wildcards.
 *
 * @param id         One of HASH_ID_PAT_*.
 * @param out_mask   Optional. If non-NULL, receives pointer to mask bytes
 *                   (static storage).
 * @param out_len    Optional. If non-NULL, receives mask length.
 *
 * @return SPOOF_OK on success, SPOOF_ERR_INVALID_ARG if id is not a pattern.
 */
spoof_status_t SPOOF_CALL spoof_hash_get_pattern_mask(
    spoof_hash_id_t id,
    const uint8_t** out_mask,
    size_t*         out_len
);

/* ============================================================================
 *  Convenience accessors (inline)
 *
 *  These wrap spoof_hash_get() for the most common IDs. They exist for
 *  readability at call sites: `spoof_hash_ntdll()` reads better than
 *  `spoof_hash_get(HASH_ID_NTDLL)`.
 * ============================================================================ */

SPOOF_INLINE uint64_t spoof_hash_ntdll(void)       { return spoof_hash_get(HASH_ID_NTDLL);       }
SPOOF_INLINE uint64_t spoof_hash_kernel32(void)    { return spoof_hash_get(HASH_ID_KERNEL32);    }
SPOOF_INLINE uint64_t spoof_hash_kernelbase(void)  { return spoof_hash_get(HASH_ID_KERNELBASE);  }

SPOOF_INLINE uint64_t spoof_hash_rtl_user_thread_start(void) {
    return spoof_hash_get(HASH_ID_RTL_USER_THREAD_START);
}
SPOOF_INLINE uint64_t spoof_hash_base_thread_init_thunk(void) {
    return spoof_hash_get(HASH_ID_BASE_THREAD_INIT_THUNK);
}
SPOOF_INLINE uint64_t spoof_hash_ldr_initialize_thunk(void) {
    return spoof_hash_get(HASH_ID_LDR_INITIALIZE_THUNK);
}

/* ============================================================================
 *  Anchor specifications
 *
 *  Declarative descriptions of "what to find". Each spec says:
 *    - which export to resolve (hash_name)
 *    - what byte pattern must precede the return address (pattern/mask)
 *    - how to derive the retaddr from the pattern match (ret_offset)
 *    - priority order (0 = highest priority)
 *    - which module to scan (0=ntdll, 1=kernel32, 2=kernelbase)
 *
 *  The gadget_finder iterates over this table, tries each spec in priority
 *  order, and stops on the first success. Adding a new anchor = add a new
 *  entry here (no changes to gadget_finder.c needed).
 * ============================================================================ */

/* Module selectors for anchor_spec_t.module */
#define SPOOF_MODULE_NTDLL       0u
#define SPOOF_MODULE_KERNEL32    1u
#define SPOOF_MODULE_KERNELBASE  2u

/* Anchor kinds — which category of anchor is being described. */
typedef enum spoof_anchor_kind {
    SPOOF_ANCHOR_RETADDR = 0,   /* return address after a call       */
    SPOOF_ANCHOR_GADGET  = 1,   /* standalone gadget (jmp / syscall) */
} spoof_anchor_kind_t;

/**
 * anchor_spec_ex_t — extended anchor specification.
 *
 * Superset of anchor_spec_t (in spoof_types.h) that adds the anchor kind
 * and an explicit export-hash-ID (so the finder can call spoof_hash_get
 * instead of storing the hash inline).
 *
 * Field order matters for initialization with designated initializers.
 */
typedef struct anchor_spec_ex {
    spoof_anchor_kind_t kind;
    spoof_hash_id_t     export_hash_id;   /* which export to look inside  */
    spoof_hash_id_t     pattern_hash_id;  /* which pattern to scan for    */
    int8_t              ret_offset;       /* offset from pattern start    */
    uint8_t             module;           /* SPOOF_MODULE_*               */
    uint8_t             priority;         /* 0 = highest                  */
    uint8_t             reserved;         /* pad                          */
} anchor_spec_ex_t;

/**
 * spoof_anchor_table — the global, read-only anchor table.
 *
 * The array is NULL-terminated (last entry has kind == (spoof_anchor_kind_t)-1).
 * gadget_finder walks this table in order (sorted by priority by the table
 * author, not by the engine — the engine trusts the order).
 *
 * @return Pointer to the static table. Never NULL.
 */
const anchor_spec_ex_t* SPOOF_CALL spoof_anchor_table(void);

/**
 * spoof_anchor_count — number of entries in spoof_anchor_table().
 *
 * @return Count (excluding the sentinel).
 */
size_t SPOOF_CALL spoof_anchor_count(void);

/* ============================================================================
 *  Debug
 * ============================================================================ */

/**
 * spoof_hash_dump — print all hash values to stderr.
 *
 * Diagnostic helper. Prints each ID and its computed value in hex.
 * Does nothing if tables are not initialized.
 */
void SPOOF_CALL spoof_hash_dump(void);

#ifdef __cplusplus
}
#endif

#endif /* STACKSPOOF_HASH_TABLES_H */
