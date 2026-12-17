#ifndef STACKSPOOF_SPOOF_CONFIG_H
#define STACKSPOOF_SPOOF_CONFIG_H

#include <stackspoof/spoof_types.h>

#ifdef __cplusplus
extern "C" {
#endif

/* ============================================================================
 *  Engine version
 * ============================================================================ */

#define SPOOF_ENGINE_VERSION_MAJOR  1
#define SPOOF_ENGINE_VERSION_MINOR  0
#define SPOOF_ENGINE_VERSION_PATCH  0

#define SPOOF_ENGINE_VERSION_STRING "1.0.0"

/* ============================================================================
 *  Fake-stack sizing
 *
 *  The thread-local fake stack must be large enough to hold:
 *    - 0x20 shadow space
 *    - SPOOF_MAX_ARGS * 8 bytes of stack args
 *    - 16 bytes for retaddr_base / retaddr_rtl
 *    - safety margin for alignment rounding
 *
 *  Minimum viable: 0x20 + 16*8 + 16 = 0x130. We default to 0x8000 (32 KiB)
 *  to be generous and avoid accidental overflows in debug builds.
 * ============================================================================ */

#ifndef SPOOF_FAKE_STACK_SIZE
#  define SPOOF_FAKE_STACK_SIZE     0x8000u   /* 32 KiB */
#endif

/* Alignment of the fake stack top (Windows x64 ABI requires 16). */
#define SPOOF_FAKE_STACK_ALIGN      16u

/* Maximum bytes above fake_top that args+frames may consume. */
#define SPOOF_FAKE_STACK_MAX_USE    (0x20u + SPOOF_MAX_ARGS * 8u + 16u)

/* Compile-time sanity check. */
#if SPOOF_FAKE_STACK_SIZE < SPOOF_FAKE_STACK_MAX_USE
#  error "SPOOF_FAKE_STACK_SIZE too small for SPOOF_MAX_ARGS"
#endif

/* ============================================================================
 *  Anchor scan limits
 *
 *  When scanning a module's .text for gadgets/retaddrs, we cap the search to
 *  avoid pathological cases (huge sections, corrupted PE). Default is 16 MiB
 *  which comfortably covers ntdll (~2 MiB) and kernel32 (~1 MiB).
 * ============================================================================ */

#ifndef SPOOF_MAX_ANCHOR_SCAN_BYTES
#  define SPOOF_MAX_ANCHOR_SCAN_BYTES  (16u * 1024u * 1024u)
#endif

/* Maximum number of candidate anchors kept per category during scan. */
#ifndef SPOOF_MAX_ANCHOR_CANDIDATES
#  define SPOOF_MAX_ANCHOR_CANDIDATES  32u
#endif

/* ============================================================================
 *  Cache policy
 * ============================================================================ */

/* Disk cache location (relative to %LOCALAPPDATA%, no leading slash). */
#ifndef SPOOF_DISK_CACHE_SUBDIR
#  define SPOOF_DISK_CACHE_SUBDIR     "stackspoof"
#endif

/* Disk cache filename. */
#ifndef SPOOF_DISK_CACHE_FILENAME
#  define SPOOF_DISK_CACHE_FILENAME   "anchors.bin"
#endif

/* Magic bytes at the start of a disk cache file ("SSPO"). */
#define SPOOF_DISK_CACHE_MAGIC        0x4F505353u  /* 'SSPO' little-endian */

/* Disk cache format version — bump if layout changes. */
#define SPOOF_DISK_CACHE_FORMAT       1u

/* ============================================================================
 *  Timeouts & retry policy
 * ============================================================================ */

/* Milliseconds to wait for the anchor cache SRW lock. */
#ifndef SPOOF_CACHE_LOCK_TIMEOUT_MS
#  define SPOOF_CACHE_LOCK_TIMEOUT_MS 5000u
#endif

/* Number of times to retry anchor discovery if validation fails. */
#ifndef SPOOF_ANCHOR_DISCOVERY_RETRIES
#  define SPOOF_ANCHOR_DISCOVERY_RETRIES  3u
#endif

/* ============================================================================
 *  Debug / logging
 *
 *  SPOOF_LOG_LEVEL is baked in at compile time. Release builds should define
 *  SPOOF_LOG_LEVEL to 0 to strip all logging calls entirely (dead-code elim).
 *
 *    0 = silent
 *    1 = errors only
 *    2 = warnings + errors
 *    3 = info
 *    4 = verbose (per-anchor diagnostics)
 * ============================================================================ */

#ifndef SPOOF_LOG_LEVEL
#  ifdef NDEBUG
#    define SPOOF_LOG_LEVEL 1
#  else
#    define SPOOF_LOG_LEVEL 3
#  endif
#endif

/* Log sink: user-overridable via SPOOF_LOG_FN before including this header.
 * When SPOOF_LOG_LEVEL == 0 the sink is compiled out entirely (no stdio, and
 * even the *_dump() helpers become no-ops). */
#ifndef SPOOF_LOG_FN
#  if SPOOF_LOG_LEVEL == 0
#    define SPOOF_LOG_FN(fmt, ...)  ((void)0)
#  else
#    include <stdio.h>
#    define SPOOF_LOG_FN(fmt, ...)  fprintf(stderr, fmt, ##__VA_ARGS__)
#  endif
#endif

#if SPOOF_LOG_LEVEL >= 1
#  define SPOOF_LOG_ERROR(fmt, ...) \
       do { if (SPOOF_LOG_LEVEL >= 1) SPOOF_LOG_FN("[spoof][E] " fmt "\n", ##__VA_ARGS__); } while (0)
#else
#  define SPOOF_LOG_ERROR(fmt, ...) ((void)0)
#endif

#if SPOOF_LOG_LEVEL >= 2
#  define SPOOF_LOG_WARN(fmt, ...) \
       do { if (SPOOF_LOG_LEVEL >= 2) SPOOF_LOG_FN("[spoof][W] " fmt "\n", ##__VA_ARGS__); } while (0)
#else
#  define SPOOF_LOG_WARN(fmt, ...) ((void)0)
#endif

#if SPOOF_LOG_LEVEL >= 3
#  define SPOOF_LOG_INFO(fmt, ...) \
       do { if (SPOOF_LOG_LEVEL >= 3) SPOOF_LOG_FN("[spoof][I] " fmt "\n", ##__VA_ARGS__); } while (0)
#else
#  define SPOOF_LOG_INFO(fmt, ...) ((void)0)
#endif

#if SPOOF_LOG_LEVEL >= 4
#  define SPOOF_LOG_VERBOSE(fmt, ...) \
       do { if (SPOOF_LOG_LEVEL >= 4) SPOOF_LOG_FN("[spoof][V] " fmt "\n", ##__VA_ARGS__); } while (0)
#else
#  define SPOOF_LOG_VERBOSE(fmt, ...) ((void)0)
#endif

/* ============================================================================
 *  Feature toggles (compile-time)
 *
 *  Disable features you do not need to shrink binary size and attack surface.
 * ============================================================================ */

/* Enable disk-backed anchor cache. */
#ifndef SPOOF_FEATURE_DISK_CACHE
#  define SPOOF_FEATURE_DISK_CACHE  1
#endif

/* Enable syscall;ret mode. Requires finding the gadget during init. */
#ifndef SPOOF_FEATURE_SYSCALL_MODE
#  define SPOOF_FEATURE_SYSCALL_MODE 1
#endif

/* Enable forwarder resolution (kernel32 -> kernelbase). */
#ifndef SPOOF_FEATURE_FORWARDERS
#  define SPOOF_FEATURE_FORWARDERS  1
#endif

/* Enable XMM (float/double) argument forwarding. */
#ifndef SPOOF_FEATURE_XMM_ARGS
#  define SPOOF_FEATURE_XMM_ARGS    1
#endif

/* ============================================================================
 *  Calling convention macro
 *
 *  Windows x64 has a single C ABI (Microsoft x64). GCC/Clang on MinGW use it.
 *  This macro exists to make the ABI explicit in prototypes.
 * ============================================================================ */

#if defined(_WIN32) || defined(__CYGWIN__)
#  define SPOOF_CALL   __cdecl
#else
#  define SPOOF_CALL
#endif

/* ============================================================================
 *  Compile-time assertions helper
 * ============================================================================ */

#if defined(__STDC_VERSION__) && __STDC_VERSION__ >= 201112L
#  define SPOOF_STATIC_ASSERT(cond, msg) _Static_assert((cond), msg)
#elif defined(__cplusplus) && __cplusplus >= 201103L
#  define SPOOF_STATIC_ASSERT(cond, msg) static_assert((cond), msg)
#else
#  define SPOOF_STATIC_ASSERT(cond, msg) typedef char spoof_sa_##__LINE__[(cond) ? 1 : -1]
#endif

#ifdef __cplusplus
}
#endif

#endif /* STACKSPOOF_SPOOF_CONFIG_H */
