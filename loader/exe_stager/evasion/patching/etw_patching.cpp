#include <windows.h>
#include <evntprov.h>
#include <tlhelp32.h>
#include "api_resolver/resolver.h"

typedef BOOL   (WINAPI* pGetThreadContext)(HANDLE, LPCONTEXT);
typedef BOOL   (WINAPI* pSetThreadContext)(HANDLE, const CONTEXT*);
typedef HANDLE (WINAPI* pGetCurrentThread)();
typedef HANDLE (WINAPI* pOpenThread)(DWORD, BOOL, DWORD);
typedef DWORD  (WINAPI* pSuspendThread)(HANDLE);
typedef DWORD  (WINAPI* pResumeThread)(HANDLE);
typedef BOOL   (WINAPI* pCloseHandle)(HANDLE);
typedef HANDLE (WINAPI* pCreateToolhelp32Snapshot)(DWORD, DWORD);
typedef BOOL   (WINAPI* pThread32First)(HANDLE, LPTHREADENTRY32);
typedef BOOL   (WINAPI* pThread32Next)(HANDLE, LPTHREADENTRY32);
typedef DWORD  (WINAPI* pGetCurrentThreadId)();
typedef DWORD  (WINAPI* pGetCurrentProcessId)();
typedef PVOID  (WINAPI* pAddVectoredExceptionHandler)(ULONG, PVECTORED_EXCEPTION_HANDLER);

static PVOID ResolveKernel32(DWORD hash) {
    PVOID k32 = GetModuleBaseByHash(H_KERNEL32_DLL, false);
    if (!k32) return nullptr;
    return GetExportByHash(k32, hash);
}

static PVOID g_EtwEventWrite = nullptr;
static bool  g_vehInstalled = false;
static int   g_etwState = 0; /* 0 = not initialized, 1 = ready, 2 = failed */

LONG WINAPI VEHandler(PEXCEPTION_POINTERS pExceptionInfo) {
    if (pExceptionInfo->ExceptionRecord->ExceptionCode != EXCEPTION_SINGLE_STEP)
        return EXCEPTION_CONTINUE_SEARCH;

    if (!g_EtwEventWrite)
        return EXCEPTION_CONTINUE_SEARCH;

    PCONTEXT ctx = pExceptionInfo->ContextRecord;

    if ((ctx->Dr6 & 0x1) &&
        (ctx->Rip == (DWORD64)g_EtwEventWrite ||
         ctx->Rip - 1 == (DWORD64)g_EtwEventWrite)) {
        ctx->Rax = 0;
        ctx->Rip = *(DWORD64*)ctx->Rsp;
        ctx->Rsp += 8;
        ctx->Dr6 = 0;
        return EXCEPTION_CONTINUE_EXECUTION;
    }

    return EXCEPTION_CONTINUE_SEARCH;
}

static bool SetHWBPOnThread(HANDLE hThread, PVOID Address, int regIndex) {
    if (!hThread || !Address) return false;
    if (regIndex != 0 && regIndex != 1) return false;

    pGetThreadContext MyGetThreadContext =
        (pGetThreadContext)ResolveKernel32(H_GETTHREADCONTEXT);
    pSetThreadContext MySetThreadContext =
        (pSetThreadContext)ResolveKernel32(H_SETTHREADCONTEXT);
    if (!MyGetThreadContext || !MySetThreadContext) return false;

    CONTEXT ctx = {};
    ctx.ContextFlags = CONTEXT_DEBUG_REGISTERS;

    if (!MyGetThreadContext(hThread, &ctx))
        return false;

    DWORD_PTR* dr = (regIndex == 0) ? &ctx.Dr0 : &ctx.Dr1;
    *dr = reinterpret_cast<DWORD_PTR>(Address);

    int shift = regIndex * 2;
    ctx.Dr7 = (ctx.Dr7 & ~(0x3ull << shift)) | (0x1ull << shift);

    int rwLenShift = 16 + (regIndex * 4);
    ctx.Dr7 &= ~(0xFull << rwLenShift);

    ctx.Dr6 = 0;

    return MySetThreadContext(hThread, &ctx) != FALSE;
}

bool SetHWBP(PVOID Address, int regIndex) {
    pGetCurrentThread MyGetCurrentThread =
        (pGetCurrentThread)ResolveKernel32(H_GETCURRENTTHREAD);
    if (!MyGetCurrentThread) return false;
    return SetHWBPOnThread(MyGetCurrentThread(), Address, regIndex);
}

static void PatchThreadByID(DWORD threadId) {
    if (!g_EtwEventWrite) return;

    pGetCurrentThreadId MyGetCurrentThreadId =
        (pGetCurrentThreadId)ResolveKernel32(H_GETCURRENTTHREADID);
    if (MyGetCurrentThreadId && threadId == MyGetCurrentThreadId()) return;

    pOpenThread MyOpenThread = (pOpenThread)ResolveKernel32(H_OPENTHREAD);
    pSuspendThread MySuspendThread = (pSuspendThread)ResolveKernel32(H_SUSPENDTHREAD);
    pResumeThread MyResumeThread = (pResumeThread)ResolveKernel32(H_RESUMETHREAD);
    pCloseHandle MyCloseHandle = (pCloseHandle)ResolveKernel32(H_CLOSEHANDLE);
    if (!MyOpenThread || !MySuspendThread || !MyResumeThread || !MyCloseHandle) return;

    HANDLE hThread = MyOpenThread(
        THREAD_SUSPEND_RESUME | THREAD_GET_CONTEXT | THREAD_SET_CONTEXT,
        FALSE,
        threadId);
    if (!hThread) return;

    DWORD prevSuspend = MySuspendThread(hThread);
    if (prevSuspend != (DWORD)-1) {
        (void)SetHWBPOnThread(hThread, g_EtwEventWrite, 0);
        MyResumeThread(hThread);
    }

    MyCloseHandle(hThread);
}

static void PatchExistingThreads(void) {
    pCreateToolhelp32Snapshot MyCreateToolhelp32Snapshot =
        (pCreateToolhelp32Snapshot)ResolveKernel32(H_CREATETOOLHELP32SNAPSHOT);
    pThread32First MyThread32First =
        (pThread32First)ResolveKernel32(H_THREAD32FIRST);
    pThread32Next MyThread32Next =
        (pThread32Next)ResolveKernel32(H_THREAD32NEXT);
    pGetCurrentProcessId MyGetCurrentProcessId =
        (pGetCurrentProcessId)ResolveKernel32(H_GETCURRENTPROCESSID);
    pCloseHandle MyCloseHandle =
        (pCloseHandle)ResolveKernel32(H_CLOSEHANDLE);

    if (!MyCreateToolhelp32Snapshot || !MyThread32First || !MyThread32Next ||
        !MyGetCurrentProcessId || !MyCloseHandle)
        return;

    HANDLE snap = MyCreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0);
    if (snap == INVALID_HANDLE_VALUE) return;

    THREADENTRY32 te = {};
    te.dwSize = sizeof(te);
    DWORD selfPid = MyGetCurrentProcessId();

    if (MyThread32First(snap, &te)) {
        do {
            if (te.th32OwnerProcessID == selfPid)
                PatchThreadByID(te.th32ThreadID);
        } while (MyThread32Next(snap, &te));
    }

    MyCloseHandle(snap);
}

bool etwpatching() {
    if (g_etwState == 1) return g_EtwEventWrite != nullptr;
    if (g_etwState == 2) return false;

    if (!g_EtwEventWrite) {
        PVOID hNtdll = GetModuleBaseByHash(H_NTDLL_DLL, false);
        if (!hNtdll) {
            g_etwState = 2;
            return false;
        }

        g_EtwEventWrite = GetExportByHash(hNtdll, H_ETWEVENTWRITE);
        if (!g_EtwEventWrite) {
            g_etwState = 2;
            return false;
        }
    }

    if (!g_vehInstalled) {
        pAddVectoredExceptionHandler MyAddVectoredExceptionHandler =
            (pAddVectoredExceptionHandler)ResolveKernel32(H_ADDVECTOREDEXCEPTIONHANDLER);
        if (!MyAddVectoredExceptionHandler ||
            !MyAddVectoredExceptionHandler(1, VEHandler)) {
            g_etwState = 2;
            return false;
        }
        g_vehInstalled = true;
    }

    if (!SetHWBP(g_EtwEventWrite, 0)) {
        g_etwState = 2;
        return false;
    }

    PatchExistingThreads();

    g_etwState = 1;
    return true;
}

bool EtwPatchCurrentThread() {
    if (!g_EtwEventWrite || !g_vehInstalled)
        return false;
    return SetHWBP(g_EtwEventWrite, 0);
}
