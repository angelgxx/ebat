#include <windows.h>
#include "evasion/spoof/spoof_beacon.h"

// 0 = not attempted, 1 = ready, 2 = failed (cached, don't retry every call)
static volatile LONG g_spoofState = 0;

int SpoofInit(void) {
    LONG st = InterlockedCompareExchange(&g_spoofState, 0, 0);
    if (st == 1) return 1;
    if (st == 2) return 0;

    // An explicit init overrides the failed-cache from a previous attempt.
    spoof_status_t r = spoof_engine_init(nullptr);
    LONG newState = (r == SPOOF_OK) ? 1 : 2;
    InterlockedExchange(&g_spoofState, newState);
    return newState == 1;
}

int SpoofReady(void) {
    return InterlockedCompareExchange(&g_spoofState, 0, 0) == 1;
}
