#pragma once
#include <windows.h>
#include <winternl.h>

#include "crt/vector.h"
#include "crt/Mystring.h"


constexpr DWORD HashName(const char* str)
{
    DWORD hash = 5381;
    while (*str) {
        hash = ((hash << 5) + hash) + static_cast<BYTE>(*str);
        ++str;
    }
    return hash;
}


struct SyscallEntry {
    DWORD  ssn;
    DWORD  funcRva;
    PVOID  funcAddr;
    PVOID  syscallAddr;
    DWORD  hash;
};


struct SyscallTableByHash {
    PVOID gate = nullptr;
    Vector<SyscallEntry> entries;
};


bool BuildSyscallTable(const wchar_t* moduleName, SyscallTableByHash& out);
const SyscallEntry* FindSyscallByHash(const SyscallTableByHash& table, DWORD hash);
bool EnsureSyscallTable();

#ifdef __cplusplus
extern "C" {
#endif

NTSTATUS RGSyscall(
    PVOID a1, PVOID a2, PVOID a3, PVOID a4,
    PVOID a5, PVOID a6, PVOID a7, PVOID a8,
    PVOID a9, PVOID a10, PVOID a11,
    DWORD ssn, PVOID gate
);

#ifdef __cplusplus
}
#endif


extern SyscallTableByHash g_Table;


inline NTSTATUS CallSyscall(DWORD hash,
                            PVOID a1 = nullptr, PVOID a2 = nullptr, PVOID a3 = nullptr, PVOID a4 = nullptr,
                            PVOID a5 = nullptr, PVOID a6 = nullptr, PVOID a7 = nullptr, PVOID a8 = nullptr,
                            PVOID a9 = nullptr, PVOID a10 = nullptr, PVOID a11 = nullptr)
{
    const SyscallEntry* e = FindSyscallByHash(g_Table, hash);
    if (!e) return (NTSTATUS)0xC000007F;
    return RGSyscall(a1, a2, a3, a4, a5, a6, a7, a8, a9, a10, a11, e->ssn, g_Table.gate);
}


// ---- обёртки над Nt* ----
inline NTSTATUS s_NtAllocateVirtualMemory(
    HANDLE ProcessHandle, PVOID* BaseAddress, ULONG_PTR ZeroBits,
    PSIZE_T RegionSize, ULONG AllocationType, ULONG Protect)
{
    return CallSyscall(HashName("NtAllocateVirtualMemory"),
        ProcessHandle, BaseAddress, (PVOID)ZeroBits, RegionSize,
        (PVOID)(ULONG_PTR)AllocationType, (PVOID)(ULONG_PTR)Protect);
}

inline NTSTATUS s_NtWriteVirtualMemory(
    HANDLE ProcessHandle, PVOID BaseAddress, PVOID Buffer,
    SIZE_T BufferSize, PSIZE_T NumberOfBytesWritten)
{
    return CallSyscall(HashName("NtWriteVirtualMemory"),
        ProcessHandle, BaseAddress, Buffer,
        (PVOID)BufferSize, NumberOfBytesWritten);
}

inline NTSTATUS s_NtReadVirtualMemory(
    HANDLE ProcessHandle, PVOID BaseAddress, PVOID Buffer,
    SIZE_T BufferSize, PSIZE_T NumberOfBytesRead)
{
    return CallSyscall(HashName("NtReadVirtualMemory"),
        ProcessHandle, BaseAddress, Buffer,
        (PVOID)BufferSize, NumberOfBytesRead);
}

inline NTSTATUS s_NtProtectVirtualMemory(
    HANDLE ProcessHandle, PVOID* BaseAddress, PSIZE_T RegionSize,
    ULONG NewProtect, PULONG OldProtect)
{
    return CallSyscall(HashName("NtProtectVirtualMemory"),
        ProcessHandle, BaseAddress, RegionSize,
        (PVOID)(ULONG_PTR)NewProtect, OldProtect);
}

inline NTSTATUS s_NtCreateThreadEx(
    PHANDLE ThreadHandle, ACCESS_MASK DesiredAccess, POBJECT_ATTRIBUTES ObjectAttributes,
    HANDLE ProcessHandle, PVOID StartRoutine, PVOID Argument,
    ULONG CreateFlags, SIZE_T ZeroBits, SIZE_T StackSize,
    SIZE_T MaximumStackSize, PVOID AttributeList)
{
    return CallSyscall(HashName("NtCreateThreadEx"),
        ThreadHandle, (PVOID)(ULONG_PTR)DesiredAccess, ObjectAttributes,
        ProcessHandle, StartRoutine, Argument,
        (PVOID)(ULONG_PTR)CreateFlags, (PVOID)ZeroBits, (PVOID)StackSize,
        (PVOID)MaximumStackSize, AttributeList);
}

inline NTSTATUS s_NtResumeThread(HANDLE ThreadHandle, PULONG PreviousSuspendCount)
{
    return CallSyscall(HashName("NtResumeThread"),
        ThreadHandle, PreviousSuspendCount);
}

inline NTSTATUS s_NtSuspendThread(HANDLE ThreadHandle, PULONG PreviousSuspendCount)
{
    return CallSyscall(HashName("NtSuspendThread"),
        ThreadHandle, PreviousSuspendCount);
}

inline NTSTATUS s_NtGetContextThread(HANDLE ThreadHandle, PCONTEXT ThreadContext)
{
    return CallSyscall(HashName("NtGetContextThread"),
        ThreadHandle, ThreadContext);
}

inline NTSTATUS s_NtSetContextThread(HANDLE ThreadHandle, PCONTEXT ThreadContext)
{
    return CallSyscall(HashName("NtSetContextThread"),
        ThreadHandle, ThreadContext);
}

inline NTSTATUS s_NtQueueApcThread(
    HANDLE ThreadHandle, PVOID ApcRoutine,
    PVOID ApcArgument1, PVOID ApcArgument2, PVOID ApcArgument3)
{
    return CallSyscall(HashName("NtQueueApcThread"),
        ThreadHandle, ApcRoutine,
        ApcArgument1, ApcArgument2, ApcArgument3);
}

inline NTSTATUS s_NtWaitForSingleObject(HANDLE Handle, BOOLEAN Alertable, PLARGE_INTEGER Timeout)
{
    return CallSyscall(HashName("NtWaitForSingleObject"),
        Handle, (PVOID)(ULONG_PTR)Alertable, Timeout);
}

inline NTSTATUS s_NtOpenProcess(
    PHANDLE ProcessHandle, ACCESS_MASK DesiredAccess,
    POBJECT_ATTRIBUTES ObjectAttributes, PVOID ClientId)
{
    return CallSyscall(HashName("NtOpenProcess"),
        ProcessHandle, (PVOID)(ULONG_PTR)DesiredAccess,
        ObjectAttributes, ClientId);
}

inline NTSTATUS s_NtCreateProcessEx(
    PHANDLE ProcessHandle, ACCESS_MASK DesiredAccess, POBJECT_ATTRIBUTES ObjectAttributes,
    HANDLE ParentProcess, ULONG Flags, HANDLE SectionHandle,
    HANDLE DebugPort, HANDLE ExceptionPort, ULONG JobMemberLevel)
{
    return CallSyscall(HashName("NtCreateProcessEx"),
        ProcessHandle, (PVOID)(ULONG_PTR)DesiredAccess, ObjectAttributes,
        ParentProcess, (PVOID)(ULONG_PTR)Flags, SectionHandle,
        DebugPort, ExceptionPort, (PVOID)(ULONG_PTR)JobMemberLevel);
}

inline NTSTATUS s_NtQueryInformationProcess(
    HANDLE ProcessHandle, PROCESSINFOCLASS ProcessInformationClass,
    PVOID ProcessInformation, ULONG ProcessInformationLength,
    PULONG ReturnLength)
{
    return CallSyscall(HashName("NtQueryInformationProcess"),
        ProcessHandle, (PVOID)(ULONG_PTR)ProcessInformationClass,
        ProcessInformation, (PVOID)(ULONG_PTR)ProcessInformationLength,
        ReturnLength);
}

inline NTSTATUS s_NtTerminateProcess(HANDLE ProcessHandle, NTSTATUS ExitStatus)
{
    return CallSyscall(HashName("NtTerminateProcess"),
        ProcessHandle, (PVOID)(ULONG_PTR)ExitStatus);
}

inline NTSTATUS s_NtClose(HANDLE Handle)
{
    return CallSyscall(HashName("NtClose"), Handle);
}

inline NTSTATUS s_NtFreeVirtualMemory(
    HANDLE ProcessHandle, PVOID* BaseAddress,
    PSIZE_T RegionSize, ULONG FreeType)
{
    return CallSyscall(HashName("NtFreeVirtualMemory"),
        ProcessHandle, BaseAddress, RegionSize,
        (PVOID)(ULONG_PTR)FreeType);
}