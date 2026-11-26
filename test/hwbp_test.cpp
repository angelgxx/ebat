#pragma once
#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0601
#endif
#include <windows.h>

LONG WINAPI VEHandler(PEXCEPTION_POINTERS pExceptionInfo) {
    if (pExceptionInfo->ExceptionRecord->ExceptionCode == EXCEPTION_SINGLE_STEP) {
        PCONTEXT ctx = pExceptionInfo->ContextRecord;
        if ((ctx->Dr6 & 0x1) || (ctx->Dr6 & 0x2)) {
            ctx->Rax = 0;
            DWORD64 returnAddress = *(DWORD64*)ctx->Rsp;
            ctx->Rip = returnAddress;
            ctx->Rsp += 8;
            ctx->Dr6 = 0;
            return EXCEPTION_CONTINUE_EXECUTION;
        }
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

bool SetHWBP(PVOID address, int regIndex) {
    CONTEXT ctx = {};
    ctx.ContextFlags = CONTEXT_DEBUG_REGISTERS;
    HANDLE hThread = GetCurrentThread();
    if (!GetThreadContext(hThread, &ctx)) return false;

    DWORD_PTR* dr = nullptr;
    if (regIndex == 0) dr = &ctx.Dr0;
    else if (regIndex == 1) dr = &ctx.Dr1;
    else return false;

    *dr = reinterpret_cast<DWORD_PTR>(address);
    int shift = regIndex * 2;
    ctx.Dr7 = (ctx.Dr7 & ~(0x3ull << shift)) | (0x1ull << shift); 
    int rwLenShift = 16 + (regIndex * 4);
    ctx.Dr7 &= ~(0xFull << rwLenShift);
    ctx.Dr6 = 0;

    return SetThreadContext(hThread, &ctx);
}
