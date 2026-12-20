#include <windows.h>
#include "Utils.h"
#include "api_resolver/resolver.h"
#include "evasion/spoof/spoof_beacon.h"

typedef VOID (WINAPI* pGetSystemTimeAsFileTime)(LPFILETIME);
typedef DWORD (WINAPI* pGetFullPathNameW)(LPCWSTR, DWORD, LPWSTR, LPWSTR*);

long long UnixTimeNow() {
    FILETIME ft;
    PVOID k32 = GetModuleBaseByHash(H_KERNEL32_DLL, false);
    if (!k32) return 0;

    pGetSystemTimeAsFileTime MyGetSystemTimeAsFileTime =
        (pGetSystemTimeAsFileTime)GetExportByHash(k32, H_GETSYSTEMTIMEASFILETIME);
    if (!MyGetSystemTimeAsFileTime) return 0;

    SpoofVoid(MyGetSystemTimeAsFileTime, &ft);
    ULARGE_INTEGER uli;
    uli.LowPart  = ft.dwLowDateTime;
    uli.HighPart = ft.dwHighDateTime;
    return (long long)(uli.QuadPart / 10000000ULL) - 11644473600LL;
}

bool GetAbsolutePath(const wchar_t* relativePath, wchar_t* outBuffer, DWORD bufferSize) {
    PVOID k32 = GetModuleBaseByHash(H_KERNEL32_DLL, false);
    if (!k32) return false;

    pGetFullPathNameW MyGetFullPathNameW =
        (pGetFullPathNameW)GetExportByHash(k32, H_GETFULLPATHNAMEW);
    if (!MyGetFullPathNameW) return false;

    DWORD result = (DWORD)SpoofV(MyGetFullPathNameW, relativePath, bufferSize, outBuffer, NULL);
    return (result > 0 && result < bufferSize);
}
