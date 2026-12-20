#pragma once

#include <stdint.h>
#include <stackspoof/stackspoof.h>

#ifdef __cplusplus
extern "C" {
#endif

/* One-time initialisation of the stack-spoof engine. Returns non-zero on
 * success. Safe to call multiple times; failure is cached and non-fatal. */
int  SpoofInit(void);

/* Non-zero if the engine is initialised and usable. */
int  SpoofReady(void);

#ifdef __cplusplus
} /* extern "C" */

/* Direct (unspoofed) call helper: casts each value to the target's declared
 * parameter type before the call. */
template <typename R, typename... Ps, typename... Ts>
static inline R SpoofDirect(R (*fn)(Ps...), Ts... vals) {
    return fn((Ps)(uintptr_t)(vals)...);
}

/* SpoofV — call `fn` with `vals...` through the spoof engine when available.
 *
 * If the engine is not ready, this is an ordinary, unspoofed call — so callers
 * can use it unconditionally without a separate fallback path.
 *
 * The return value is a uint64_t; cast it at the call site to the real type
 * (e.g. (HINTERNET)SpoofV(...), (BOOL)SpoofV(...)).
 */
template <typename Fn, typename... Ts>
static inline uint64_t SpoofV(Fn fn, Ts... vals) {
    if (SpoofReady()) {
        uint64_t a[(sizeof...(Ts) > 0) ? sizeof...(Ts) : 1] = {
            (uint64_t)(uintptr_t)vals...
        };
        uint64_t r = 0;
        if (spoof_call((void*)fn, (uint32_t)sizeof...(Ts), a, &r) == SPOOF_OK)
            return r;
    }
    return (uint64_t)(uintptr_t)SpoofDirect(fn, vals...);
}

/* SpoofVoid — same as SpoofV for functions returning void (e.g. Sleep). */
template <typename Fn, typename... Ts>
static inline void SpoofVoid(Fn fn, Ts... vals) {
    if (SpoofReady()) {
        uint64_t a[(sizeof...(Ts) > 0) ? sizeof...(Ts) : 1] = {
            (uint64_t)(uintptr_t)vals...
        };
        uint64_t r = 0;
        if (spoof_call((void*)fn, (uint32_t)sizeof...(Ts), a, &r) == SPOOF_OK)
            return;
    }
    SpoofDirect(fn, vals...);
}

#endif /* __cplusplus */
