#ifndef EKKO_H
#define EKKO_H

#include <windows.h>          // <-- PVOID, SIZE_T, DWORD, NTSTATUS, NTAPI, WINAPI
#include <winternl.h>         // <-- PCONTEXT, CONTEXT (если нужно)

// ===== структуры =====
struct SelfImageInfo {
    PVOID  base;
    SIZE_T size;
    DWORD  entryRva;
    WORD   numSections;
};

typedef struct _USTRING {
    ULONG Length;
    ULONG MaximumLength;
    PVOID Buffer;
} USTRING, *PUSTRING;

// ===== typedef'ы =====
typedef NTSTATUS (NTAPI *pNtContinue)(PCONTEXT, BOOLEAN);
typedef NTSTATUS (WINAPI *pSystemFunction032)(PUSTRING, PUSTRING);
typedef VOID     (NTAPI *pRtlCaptureContext)(PCONTEXT);
typedef void (WINAPI *pSleep)(DWORD dwMilliseconds);

typedef BOOL     (WINAPI *pCreateTimerQueueTimer)(
    PHANDLE, HANDLE, WAITORTIMERCALLBACK, PVOID, DWORD, DWORD, ULONG);

typedef BOOL     (WINAPI *pVirtualProtect)(LPVOID, SIZE_T, DWORD, PDWORD);
typedef BOOL     (WINAPI *pSetEvent)(HANDLE);
typedef DWORD    (WINAPI *pWaitForSingleObject)(HANDLE, DWORD);
typedef HANDLE   (WINAPI *pCreateEventW)(LPSECURITY_ATTRIBUTES, BOOL, BOOL, LPCWSTR);
typedef HANDLE   (WINAPI *pCreateTimerQueue)(VOID);
typedef BOOL     (WINAPI *pDeleteTimerQueue)(HANDLE);

// ===== функции =====
SelfImageInfo GetSelfImageInfo();
void EkkoSleep(DWORD jitter, PVOID base, SIZE_T size);

#endif