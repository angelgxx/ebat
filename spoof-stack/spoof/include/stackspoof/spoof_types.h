#ifndef STACKSPOOF_SPOOF_TYPES_H
#define STACKSPOOF_SPOOF_TYPES_H

#include <stdint.h>
#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

/* ============================================================================
 *  ABI versioning
 *
 *  Bump SPOOF_ABI_VERSION whenever the layout of SpoofContext, spoof_init_params_t
 *  or the asm proxy calling convention changes. The proxy trampoline checks
 *  this at build time via a static assert.
 * ============================================================================ */

#define SPOOF_ABI_VERSION  1u

/* ============================================================================
 *  Compiler / platform assumptions
 * ============================================================================ */

#if !defined(_WIN64) && !defined(__x86_64__)
#  error "stackspoof engine requires Windows x64 target"
#endif

#if defined(_MSC_VER)
#  define SPOOF_PACKED
#  define SPOOF_ALIGN(n) __declspec(align(n))
#  define SPOOF_INLINE   __forceinline
#  define SPOOF_NOINLINE __declspec(noinline)
#else
#  define SPOOF_PACKED   __attribute__((packed))
#  define SPOOF_ALIGN(n) __attribute__((aligned(n)))
#  define SPOOF_INLINE   inline __attribute__((always_inline))
#  define SPOOF_NOINLINE __attribute__((noinline))
#endif

/* Calling convention macro (needed by every public prototype, so it lives
 * here in the base header). Windows x64 has a single C ABI. */
#ifndef SPOOF_CALL
#  if defined(_WIN32) || defined(__CYGWIN__)
#    define SPOOF_CALL   __cdecl
#  else
#    define SPOOF_CALL
#  endif
#endif

/* ============================================================================
 *  Status codes
 *
 *  Every public entry point returns spoof_status_t. Zero (SPOOF_OK) means
 *  success; anything else is a specific, recoverable error.
 * ============================================================================ */

typedef enum spoof_status {
    SPOOF_OK = 0,

    /* ---- input validation ---- */
    SPOOF_ERR_INVALID_ARG        = 0x1001,  /* NULL pointer or bad parameter       */
    SPOOF_ERR_NULL_TARGET        = 0x1002,  /* target function pointer is NULL     */
    SPOOF_ERR_ARG_COUNT_TOO_HIGH = 0x1003,  /* arg_count > SPOOF_MAX_ARGS          */
    SPOOF_ERR_NULL_ARGS          = 0x1004,  /* args array is NULL but count > 0    */

    /* ---- module discovery ---- */
    SPOOF_ERR_NO_NTDLL           = 0x2001,  /* ntdll not found in PEB list         */
    SPOOF_ERR_NO_KERNEL32        = 0x2002,  /* neither kernel32 nor kernelbase     */
    SPOOF_ERR_BAD_PE_HEADER      = 0x2003,  /* module base is not a valid PE       */

    /* ---- anchor discovery ---- */
    SPOOF_ERR_NO_RTL_ANCHOR      = 0x3001,  /* RtlUserThreadStart not resolvable   */
    SPOOF_ERR_NO_BTIT_ANCHOR     = 0x3002,  /* BaseThreadInitThunk not resolvable  */
    SPOOF_ERR_NO_RETADDR         = 0x3003,  /* no suitable retaddr found           */
    SPOOF_ERR_NO_JMP_RBX         = 0x3004,  /* jmp [rbx] gadget not found          */
    SPOOF_ERR_NO_SYSCALL_GADGET  = 0x3005,  /* syscall;ret gadget not found        */
    SPOOF_ERR_NO_ANCHOR          = 0x3006,  /* generic: no anchor of any kind      */

    /* ---- validation ---- */
    SPOOF_ERR_VALIDATION         = 0x4001,  /* retaddr did not pass E8/FF15 check  */

    /* ---- runtime ---- */
    SPOOF_ERR_FAKE_STACK_TOO_SMALL = 0x5001, /* cannot fit args + frames            */
    SPOOF_ERR_PROXY_FAILED         = 0x5002, /* asm proxy faulted internally        */

    /* ---- cache ---- */
    SPOOF_ERR_CACHE_LOCK         = 0x6001,  /* SRW lock acquire failed             */
    SPOOF_ERR_CACHE_IO           = 0x6002,  /* disk cache read/write failure       */

    /* ---- unsupported ---- */
    SPOOF_ERR_UNSUPPORTED        = 0x7001,  /* feature not enabled in this build   */
} spoof_status_t;

/* ============================================================================
 *  Execution mode
 *
 *  Determines how the target is invoked:
 *    - SPOOF_MODE_CALL    — push return address, jmp target (normal call)
 *    - SPOOF_MODE_SYSCALL — set RAX=syscall_num, R10=arg0, jmp syscall;ret
 *
 *  SYSCALL mode is used only when the target is a known NT API and the
 *  syscall;ret gadget was resolved during init.
 * ============================================================================ */

typedef enum spoof_mode {
    SPOOF_MODE_CALL    = 0,
    SPOOF_MODE_SYSCALL = 1,
} spoof_mode_t;

/* ============================================================================
 *  Init / call flags
 *
 *  Bitmask passed to spoof_engine_init() and spoof_call_ex().
 * ============================================================================ */

#define SPOOF_FLAG_NONE                 0x00000000u

/* Use a caller-supplied fake-stack buffer instead of the thread-local one. */
#define SPOOF_FLAG_USER_STACK           0x00000001u

/* Skip the E8/FF15 validation step (only for advanced/debug use). */
#define SPOOF_FLAG_SKIP_VALIDATION      0x00000002u

/* Prefer syscall;ret gadget when target is a Zw* / Nt* export. */
#define SPOOF_FLAG_PREFER_SYSCALL       0x00000004u

/* Force re-scan even if the anchor cache appears valid. */
#define SPOOF_FLAG_FORCE_RESCAN         0x00000008u

/* Emit verbose diagnostics to stderr (debug builds). */
#define SPOOF_FLAG_VERBOSE              0x00000010u

/* Disable disk-backed cache (only in-memory). */
#define SPOOF_FLAG_NO_DISK_CACHE        0x00000020u

/* ============================================================================
 *  Limits
 * ============================================================================ */

/* Maximum number of arguments that spoof_call can forward to the target. */
#define SPOOF_MAX_ARGS  16u

/* Default size of the thread-local fake-stack buffer (bytes). */
#define SPOOF_DEFAULT_FAKE_STACK_SIZE  0x8000u

/* Maximum number of XMM (float/double) arguments. */
#define SPOOF_MAX_FLOAT_ARGS  4u

/* ============================================================================
 *  spoof_init_params_t
 *
 *  Passed to spoof_engine_init(). All fields are optional; zero means
 *  "use defaults". struct_size must be set to sizeof(spoof_init_params_t)
 *  so future versions can extend the struct without breaking old callers.
 * ============================================================================ */

typedef struct spoof_init_params {
    uint32_t struct_size;        /* must be sizeof(spoof_init_params_t)         */
    uint32_t flags;              /* SPOOF_FLAG_* bitmask                        */

    void*    fake_stack_buffer;  /* optional: user-supplied fake-stack buffer   */
    size_t   fake_stack_size;    /* optional: size of user buffer (>= 0x8000)   */

    uint32_t max_anchor_scan;    /* optional: cap on how many bytes to scan     */
                                 /*           per module (0 = unlimited)        */

    uint32_t reserved[4];        /* must be zero; future expansion slots        */
} spoof_init_params_t;

/* ============================================================================
 *  SpoofContext
 *
 *  This is the exact structure the asm proxy reads. Field offsets below are
 *  hard-coded in proxy_trampoline.asm — do NOT reorder. If you must change
 *  the layout, bump SPOOF_ABI_VERSION and update the proxy accordingly.
 *
 *  Layout (all fields 8-byte aligned):
 *    +0x00  fake_stack_top       (uint64_t) — 16-byte-aligned top of fake stack
 *    +0x08  retaddr_rtl          (uint64_t) — return addr in RtlUserThreadStart
 *    +0x10  retaddr_base         (uint64_t) — return addr in BaseThreadInitThunk
 *    +0x18  jmp_rbx_gadget       (uint64_t) — address of `jmp [rbx]` gadget
 *    +0x20  syscall_gadget       (uint64_t) — address of `syscall; ret` gadget
 *    +0x28  mode                 (uint32_t) — SPOOF_MODE_*
 *    +0x2C  syscall_number       (uint32_t) — SSN for SYSCALL mode
 *    +0x30  arg_count            (uint32_t) — total args forwarded
 *    +0x34  float_count          (uint32_t) — XMM args count
 *    +0x38  fixup_addr           (uint64_t) — proxy fixup label (informational)
 *    +0x40  flags                (uint32_t) — per-call flags
 *    +0x44  pad0                 (uint32_t) — reserved
 *    +0x48  real_stack_slot      (uint64_t) — scratch slot for proxy (unused)
 *    +0x50  reserved[6]          (48 bytes) — future expansion
 * ============================================================================ */

typedef struct SpoofContext {
    uint64_t fake_stack_top;       /* +0x00 */
    uint64_t retaddr_rtl;          /* +0x08 */
    uint64_t retaddr_base;         /* +0x10 */
    uint64_t jmp_rbx_gadget;       /* +0x18 */
    uint64_t syscall_gadget;       /* +0x20 */
    uint32_t mode;                 /* +0x28 */
    uint32_t syscall_number;       /* +0x2C */
    uint32_t arg_count;            /* +0x30 */
    uint32_t float_count;          /* +0x34 */
    uint64_t fixup_addr;           /* +0x38 */
    uint32_t flags;                /* +0x40 */
    uint32_t pad0;                 /* +0x44 */
    uint64_t real_stack_slot;      /* +0x48 */
    uint64_t reserved[6];          /* +0x50 .. +0x7F */
} SPOOF_ALIGN(16) SpoofContext;

/* Compile-time sanity checks: these fail the build if a field moves. */
#if defined(__STDC_VERSION__) && __STDC_VERSION__ >= 201112L
_Static_assert(offsetof(SpoofContext, fake_stack_top)  == 0x00, "ctx.fake_stack_top offset");
_Static_assert(offsetof(SpoofContext, retaddr_rtl)     == 0x08, "ctx.retaddr_rtl offset");
_Static_assert(offsetof(SpoofContext, retaddr_base)    == 0x10, "ctx.retaddr_base offset");
_Static_assert(offsetof(SpoofContext, jmp_rbx_gadget)  == 0x18, "ctx.jmp_rbx_gadget offset");
_Static_assert(offsetof(SpoofContext, syscall_gadget)  == 0x20, "ctx.syscall_gadget offset");
_Static_assert(offsetof(SpoofContext, mode)            == 0x28, "ctx.mode offset");
_Static_assert(offsetof(SpoofContext, syscall_number)  == 0x2C, "ctx.syscall_number offset");
_Static_assert(offsetof(SpoofContext, arg_count)       == 0x30, "ctx.arg_count offset");
_Static_assert(offsetof(SpoofContext, float_count)     == 0x34, "ctx.float_count offset");
_Static_assert(offsetof(SpoofContext, fixup_addr)      == 0x38, "ctx.fixup_addr offset");
_Static_assert(offsetof(SpoofContext, flags)           == 0x40, "ctx.flags offset");
_Static_assert(sizeof(SpoofContext)                    == 0x80, "ctx total size");
#endif

/* ============================================================================
 *  Anchor specification
 *
 *  Describes "what we are looking for" during anchor discovery. Used by
 *  gadget_finder to search each module. The pattern is matched with a mask
 *  (0xFF = exact byte, 0x00 = wildcard).
 * ============================================================================ */

typedef struct anchor_spec {
    uint64_t hash_name;            /* ROR13 hash of the export name to resolve  */
    uint8_t  pattern[8];           /* byte pattern around the anchor            */
    uint8_t  mask[8];              /* 0xFF = check byte, 0x00 = wildcard        */
    int8_t   ret_offset;           /* retaddr = base + offset (if pattern hits) */
    uint8_t  pattern_len;          /* 1..8                                      */
    uint8_t  priority;             /* 0 = highest; engine picks lowest non-zero */
    uint8_t  module;               /* 0=ntdll, 1=kernel32, 2=kernelbase         */
    uint8_t  reserved;             /* pad to 4-byte boundary                    */
} anchor_spec_t;

/* ============================================================================
 *  Anchor cache entry
 *
 *  Stored in anchor_cache.c. Invalidated when any of the key fields change
 *  (ntdll or kernel32 timestamp / size-of-image). This is what makes the
 *  engine survive Windows updates without hard-coded addresses.
 * ============================================================================ */

typedef struct anchor_cache_entry {
    uint64_t ntdll_base;
    uint64_t kernel32_base;
    uint32_t ntdll_ts;
    uint32_t ntdll_soi;
    uint32_t kernel32_ts;
    uint32_t kernel32_soi;

    uint64_t retaddr_rtl_user_thread_start;
    uint64_t retaddr_base_thread_init_thunk;
    uint64_t jmp_rbx_gadget;
    uint64_t syscall_ret_gadget;

    uint32_t abi_version;          /* must match SPOOF_ABI_VERSION              */
    uint32_t flags_seen;           /* flags used to build this cache            */
    uint8_t  valid;                /* 1 = usable                                */
    uint8_t  reserved[7];
} anchor_cache_entry_t;

/* ============================================================================
 *  spoof_call_ex arguments (extended form)
 *
 *  Used by spoof_call_ex() when the caller needs:
 *    - floating-point (XMM) arguments
 *    - syscall mode explicitly
 *    - per-call flags
 * ============================================================================ */

typedef struct spoof_call_args {
    void*             target;         /* target function pointer                */
    const uint64_t*   int_args;       /* array of integer/pointer args          */
    uint32_t          int_count;      /* number of int_args                     */
    const uint64_t*   float_args;     /* array of raw 64-bit float/double bits  */
    uint32_t          float_count;    /* number of float_args (0..4)            */
    uint64_t*         out_result;     /* optional: receives RAX of target       */
    uint32_t          flags;          /* per-call SPOOF_FLAG_*                  */
    uint32_t          reserved;       /* must be 0                              */
} spoof_call_args_t;

/* ============================================================================
 *  Convenience macros
 * ============================================================================ */

#define SPOOF_INIT_PARAMS_DEFAULT {                       \
    .struct_size       = sizeof(spoof_init_params_t),     \
    .flags             = SPOOF_FLAG_NONE,                 \
    .fake_stack_buffer = NULL,                            \
    .fake_stack_size   = 0,                               \
    .max_anchor_scan   = 0,                               \
    .reserved          = {0, 0, 0, 0},                    \
}

#define SPOOF_CONTEXT_ZERO {                              \
    .fake_stack_top = 0, .retaddr_rtl = 0,                \
    .retaddr_base = 0, .jmp_rbx_gadget = 0,               \
    .syscall_gadget = 0, .mode = 0, .syscall_number = 0,  \
    .arg_count = 0, .float_count = 0,                     \
    .fixup_addr = 0, .flags = 0, .pad0 = 0,               \
    .real_stack_slot = 0, .reserved = {0,0,0,0,0,0},      \
}

#ifdef __cplusplus
}
#endif

#endif /* STACKSPOOF_SPOOF_TYPES_H */
