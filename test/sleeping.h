#ifndef SLEEPING_H
#define SLEEPING_H

#include <windows.h>

// ===== typedef'ы =====
typedef HMODULE (WINAPI *pGetModuleHandleW)(LPCWSTR lpModuleName);
typedef HANDLE  (WINAPI *pGetCurrentThread)(VOID);

typedef BOOL (WINAPI *pVirtualProtect)(
    LPVOID lpAddress,
    SIZE_T dwSize,
    DWORD  flNewProtect,
    PDWORD lpflOldProtect);

typedef DWORD (WINAPI *pQueueUserAPC)(
    PAPCFUNC  pfnAPC,
    HANDLE    hThread,
    ULONG_PTR dwData);

// ===== структуры =====
struct SelfImageInfo {
    PVOID  base;
    SIZE_T size;
    DWORD  entryRva;
    WORD   numSections;
};

struct ObfuscateParams {
    PVOID  Base;
    SIZE_T Size;
    BYTE   Key;
    BOOL   Encrypt;
};

// ===== прототипы =====
bool      InitSleeping();
SelfImageInfo GetSelfImageInfo();

VOID CALLBACK ObfuscateAPC(ULONG_PTR dwParam);
void      FoliageSleep(DWORD sleepMs, PVOID base, SIZE_T size);

#endif