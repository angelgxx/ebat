#include <windows.h>
#include "evasion/spoof/spoof_beacon.h"

// 0 = not attempted, 1 = ready, 2 = failed (cached, don't retry every call)
static int g_spoofState = 0;

int SpoofInit(void) {
    if (g_spoofState == 1) return 1;
    if (g_spoofState == 2) return 0;

    spoof_status_t r = spoof_engine_init(nullptr);
    g_spoofState = (r == SPOOF_OK) ? 1 : 2;
    return g_spoofState == 1;
}

int SpoofReady(void) {
    return g_spoofState == 1;
}
