#include "antisandbox.h"
#include "api_resolver/resolver.h"
#include <windows.h>
#include <math.h>

bool SleepDetection(){
    LARGE_INTEGER freq, qpcStart, qpcEnd;
    QueryPerformanceFrequency(&freq);
    QueryPerformanceCounter(&qpcStart);

    ULONGLONG t1 = GetTickCount64();

    Sleep(3000);

    ULONGLONG t2 = GetTickCount64();
    QueryPerformanceCounter(&qpcEnd);

    ULONGLONG tickDelta = t2 - t1;

    double qpcDeltaMs = ((double)(qpcEnd.QuadPart - qpcStart.QuadPart) / freq.QuadPart) * 1000.0;

    if (tickDelta < 2500) return true;
    if (qpcDeltaMs < 2500.0) return true;
    if (fabs((double)tickDelta - qpcDeltaMs) > 500.0) return true;

    return false;
}


bool MouseDetection(){
    POINT p1;
    GetCursorPos(&p1);
    Sleep(2000);
    POINT p2;
    GetCursorPos(&p2);
    if(p1.x == p2.x && p1.y == p2.y){
        return true;
    }
    return false;
}

static int GetRefreshRate() {
    DEVMODEA dm = {};
    dm.dmSize = sizeof(dm);

    PVOID u32 = GetModuleBaseByHash(H_USER32_DLL, false);
    if (!u32) return 0;

    pEnumDisplaySettingsA myEnumDisplaySettingsA =
        (pEnumDisplaySettingsA)GetExportByHash(u32, H_ENUMDISPLAYSETTINGSA);
    if (!myEnumDisplaySettingsA) return 0;

    if (!myEnumDisplaySettingsA(NULL, ENUM_CURRENT_SETTINGS, &dm)) {
        return 0;
    }

    return (int)dm.dmDisplayFrequency;
}

bool IsSuspiciousRefreshRate() {
    int hz = GetRefreshRate();

    if (hz <= 1)  return true;
    if (hz < 30)  return true;
    if (hz > 240) return true;

    return false;
}