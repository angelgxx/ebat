#include <windows.h>
#include "Utils.h"



long long UnixTimeNow() {
    FILETIME ft;
    GetSystemTimeAsFileTime(&ft);
    ULARGE_INTEGER uli;
    uli.LowPart  = ft.dwLowDateTime;
    uli.HighPart = ft.dwHighDateTime;
    return (long long)(uli.QuadPart / 10000000ULL) - 11644473600LL;
}



bool GetAbsolutePath(const wchar_t* relativePath, wchar_t* outBuffer, DWORD bufferSize) {
    DWORD result = GetFullPathNameW(relativePath, bufferSize, outBuffer, NULL);
    
     
    return (result > 0 && result < bufferSize);
}