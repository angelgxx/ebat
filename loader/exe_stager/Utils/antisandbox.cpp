#include "antisandbox.h"
#include "api_resolver/resolver.h"

typedef ULONGLONG (WINAPI* pGetTickCount64)();
typedef VOID      (WINAPI* pSleep)(DWORD);
typedef BOOL      (WINAPI* pGetCursorPos)(LPPOINT);
typedef HMODULE   (WINAPI* pLoadLibraryW)(LPCWSTR);

static pGetTickCount64 ResolveGetTickCount64() {
    PVOID k32 = GetModuleBaseByHash(H_KERNEL32_DLL, false);
    if (!k32) return nullptr;
    return (pGetTickCount64)GetExportByHash(k32, H_GETTICKCOUNT64);
}

static pSleep ResolveSleep() {
    PVOID k32 = GetModuleBaseByHash(H_KERNEL32_DLL, false);
    if (!k32) return nullptr;
    return (pSleep)GetExportByHash(k32, H_SLEEP);
}

static pGetCursorPos ResolveGetCursorPos() {
    PVOID u32 = GetModuleBaseByHash(H_USER32_DLL, false);
    if (!u32) {
        PVOID k32 = GetModuleBaseByHash(H_KERNEL32_DLL, false);
        if (!k32) return nullptr;
        pLoadLibraryW MyLoadLibraryW =
            (pLoadLibraryW)GetExportByHash(k32, H_LOADLIBRARYW);
        if (!MyLoadLibraryW) return nullptr;
        u32 = (PVOID)MyLoadLibraryW(L"user32.dll");
        if (!u32) return nullptr;
    }
    return (pGetCursorPos)GetExportByHash(u32, H_GETCURSORPOS);
}

bool SleepDetection(){
    pGetTickCount64 MyGetTickCount64 = ResolveGetTickCount64();
    pSleep MySleep = ResolveSleep();
    if (!MyGetTickCount64 || !MySleep) return false;

    ULONGLONG t1 = MyGetTickCount64();
    MySleep(3000);
    ULONGLONG t2 = MyGetTickCount64();

    if((t2 - t1) < 2500){
        return true;
    }
    return false;
}

bool MouseDetection(){
    pGetCursorPos MyGetCursorPos = ResolveGetCursorPos();
    pSleep MySleep = ResolveSleep();
    if (!MyGetCursorPos || !MySleep) return false;

    POINT p1;
    MyGetCursorPos(&p1);
    MySleep(2000);
    POINT p2;
    MyGetCursorPos(&p2);
    if(p1.x == p2.x && p1.y == p2.y){
        return true;
    }
    return false;
}
