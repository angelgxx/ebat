#ifndef STACKSPOOF_ANCHOR_CACHE_H
#define STACKSPOOF_ANCHOR_CACHE_H

#include <stackspoof/spoof_types.h>

#ifdef __cplusplus
extern "C" {
#endif

/* ============================================================================
 *  Lifecycle
 * ============================================================================ */

/**
 * anchor_cache_init — initialize the cache lock and zero the entry.
 *
 * Safe to call multiple times; idempotent. Called implicitly by the first
 * anchor_cache_get / set / invalidate call.
 *
 * @return SPOOF_OK on success, SPOOF_ERR_CACHE_LOCK if lock init failed
 *         (should never happen).
 */
spoof_status_t SPOOF_CALL anchor_cache_init(void);

/**
 * anchor_cache_shutdown — release any resources held by the cache.
 *
 * Currently a no-op (the cache is a static struct + spin lock), but
 * provided for API symmetry and future-proofing (if we add disk cache
 * here later).
 */
void SPOOF_CALL anchor_cache_shutdown(void);

/* ============================================================================
 *  Get / set / invalidate
 * ============================================================================ */

/**
 * anchor_cache_get — retrieve a copy of the current cache entry.
 *
 * If the cache is valid, copies the entry into `out` and returns SPOOF_OK.
 * If the cache is invalid (never populated, invalidated, or ABI mismatch),
 * returns SPOOF_ERR_NO_ANCHOR and leaves `out` zeroed.
 *
 * @param out  Non-NULL. Receives the cache entry (copied under lock).
 *
 * @return SPOOF_OK if valid entry returned, SPOOF_ERR_NO_ANCHOR if cache
 *         is empty or invalid, SPOOF_ERR_INVALID_ARG if out is NULL.
 *
 * Thread-safe: yes.
 */
spoof_status_t SPOOF_CALL anchor_cache_get(anchor_cache_entry_t* out);

/**
 * anchor_cache_set — store a new cache entry.
 *
 * Copies `in` into the cache under lock. The entry's `valid` field and
 * `abi_version` are respected:
 *   - If in->valid == 0, the cache is invalidated (set to zero).
 *   - If in->abi_version != SPOOF_ABI_VERSION, the entry is rejected.
 *   - Otherwise the entry is stored and becomes the new cache content.
 *
 * @param in  Non-NULL. Entry to store.
 *
 * @return SPOOF_OK on success, SPOOF_ERR_INVALID_ARG if in is NULL,
 *         SPOOF_ERR_VALIDATION if in->abi_version mismatches.
 *
 * Thread-safe: yes.
 */
spoof_status_t SPOOF_CALL anchor_cache_set(const anchor_cache_entry_t* in);

/**
 * anchor_cache_invalidate — clear the cache.
 *
 * Sets valid = 0 and zeroes the entry. The next anchor_cache_get will
 * return SPOOF_ERR_NO_ANCHOR until a new set() succeeds.
 *
 * Thread-safe: yes.
 */
void SPOOF_CALL anchor_cache_invalidate(void);

/**
 * anchor_cache_is_valid — check whether the cache currently holds a valid entry.
 *
 * @return 1 if valid, 0 otherwise.
 *
 * Thread-safe: yes (atomic read).
 */
int SPOOF_CALL anchor_cache_is_valid(void);

/* ============================================================================
 *  Key matching
 * ============================================================================ */

/**
 * anchor_cache_matches_current — check whether the cached entry still
 *                                matches the current process state.
 *
 * Reads the current ntdll and kernel32 metadata (via PEB + PE parse) and
 * compares against the cached key. If they match, the cache is still valid
 * and can be reused. If not, the cache is stale and re-discovery is needed.
 *
 * This is the function spoof_engine_init calls at startup to decide:
 * "return SPOOF_OK immediately (cache hit)" or "run anchor discovery (cache miss)".
 *
 * @return 1 if cached key == current key, 0 if stale (or cache invalid).
 *
 * Thread-safe: yes (the read of the cached entry is under lock; the
 * metadata fetch is read-only).
 */
int SPOOF_CALL anchor_cache_matches_current(void);

/* ============================================================================
 *  Diagnostics
 * ============================================================================ */

/**
 * anchor_cache_dump — print the cached entry to stderr.
 *
 * Prints all fields of the cache entry (or "invalid" if not populated).
 * Useful during bring-up to verify what was cached.
 */
void SPOOF_CALL anchor_cache_dump(void);

#ifdef __cplusplus
}
#endif

#endif /* STACKSPOOF_ANCHOR_CACHE_H */
