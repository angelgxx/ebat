#include <windows.h>


typedef BOOL(WINAPI* pEnumDisplaySettingsA)(LPCSTR lpszDeviceName, DWORD iModeNum, DEVMODEA* lpDevMode);

bool SleepDetection();
bool MouseDetection(); 
bool IsSuspiciousRefreshRate();