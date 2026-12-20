#ifndef STACKSPOOF_STACKSPOOF_H
#define STACKSPOOF_STACKSPOOF_H

#include <stackspoof/spoof_types.h>
#include <stackspoof/spoof_config.h>

#ifdef __cplusplus
extern "C" {
#endif

spoof_status_t SPOOF_CALL spoof_engine_init(const spoof_init_params_t* params);

spoof_status_t SPOOF_CALL spoof_engine_reinit(void);

void SPOOF_CALL spoof_engine_shutdown(void);


int SPOOF_CALL spoof_engine_is_ready(void);

spoof_status_t SPOOF_CALL spoof_engine_get_status(void);

spoof_status_t SPOOF_CALL spoof_call(
    void*           target,
    uint32_t        arg_count,
    const uint64_t* args,
    uint64_t*       out_result
);

/* ============================================================================
 *  Spoofed call — extended form
 * ============================================================================ */

/**
 * spoof_call_ex — extended spoofed call with XMM args and per-call flags.
 *
 * Supports:
 *   - Integer/pointer arguments via args->int_args / args->int_count
 *   - Float/double arguments via args->float_args (raw 64-bit bit patterns)
 *     which are loaded into XMM0..XMM3 (up to SPOOF_MAX_FLOAT_ARGS).
 *   - Per-call flags (SPOOF_FLAG_PREFER_SYSCALL, SPOOF_FLAG_SKIP_VALIDATION,
 *     SPOOF_FLAG_VERBOSE) — merged with the flags from init.
 *
 * Note: In the Windows x64 ABI, floating-point arguments are passed in
 * XMM0-XMM3 regardless of position (i.e., they do NOT consume the integer
 * register slots). This function preserves that behavior: you specify
 * int_args and float_args separately, and both are forwarded correctly.
 *
 * @param args  Non-NULL. Must have target set, and int_args/float_args
 *              populated as needed.
 *
 * @return Same status codes as spoof_call() plus:
 *   SPOOF_ERR_UNSUPPORTED  — feature (e.g. XMM args) not compiled in.
 *
 * Thread-safe: yes.
 */
spoof_status_t SPOOF_CALL spoof_call_ex(const spoof_call_args_t* args);

/* ============================================================================
 *  Diagnostics / introspection
 * ============================================================================ */

/**
 * spoof_debug_dump_anchors — print resolved anchors to stderr.
 *
 * Enabled regardless of SPOOF_LOG_LEVEL — this is a diagnostic helper the
 * caller explicitly invokes. Useful during bring-up or after a Windows
 * update to confirm the engine found fresh anchors.
 *
 * Output format (one line per anchor):
 *   [anchor] rtl_ret      = 0x00007ffb... (ntdll + 0x12345)
 *   [anchor] base_ret     = 0x00007ffb... (kernel32 + 0x6789)
 *   [anchor] jmp_rbx      = 0x00007ffb... (ntdll + 0xabcde)
 *   [anchor] syscall_ret  = 0x00007ffb... (ntdll + 0x54ba0)
 *
 * @return SPOOF_OK on success, or an init error if not initialized.
 *
 * Thread-safe: yes (reads the cache under a shared lock).
 */
spoof_status_t SPOOF_CALL spoof_debug_dump_anchors(void);

/**
 * spoof_get_anchor_info — copy the current anchor cache into a caller buffer.
 *
 * Useful for tests and telemetry. The caller provides a buffer of at least
 * sizeof(anchor_cache_entry_t) bytes.
 *
 * @param out  Non-NULL buffer to receive the anchor cache snapshot.
 *
 * @return SPOOF_OK on success, SPOOF_ERR_INVALID_ARG if out is NULL,
 *         SPOOF_ERR_NO_ANCHOR if the engine is not initialized.
 *
 * Thread-safe: yes.
 */
spoof_status_t SPOOF_CALL spoof_get_anchor_info(anchor_cache_entry_t* out);

/* ============================================================================
 *  Version helpers
 * ============================================================================ */

/**
 * spoof_engine_version_string — returns a static NUL-terminated string.
 *
 * @return e.g. "1.0.0". Never NULL.
 */
const char* SPOOF_CALL spoof_engine_version_string(void);

/**
 * spoof_engine_abi_version — returns SPOOF_ABI_VERSION at build time.
 *
 * @return ABI version of the compiled engine.
 */
uint32_t SPOOF_CALL spoof_engine_abi_version(void);

#ifdef __cplusplus
}
#endif

#endif /* STACKSPOOF_STACKSPOOF_H */
