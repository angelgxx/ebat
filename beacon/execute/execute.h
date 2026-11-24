#ifndef EXECUTE_H
#define EXECUTE_H

#include <windows.h>
#include "crt/vector.h"
#include "MyWstring.h"
#include "crt/Mystring.h"
#include <winhttp.h>
#include "core/AgentConfig.h"

typedef BOOL (WINAPI *pCreateProcessW)(
    LPCWSTR               lpApplicationName,
    LPWSTR                lpCommandLine,
    LPSECURITY_ATTRIBUTES lpProcessAttributes,
    LPSECURITY_ATTRIBUTES lpThreadAttributes,
    BOOL                  bInheritHandles,
    DWORD                 dwCreationFlags,
    LPVOID                lpEnvironment,
    LPCWSTR               lpCurrentDirectory,
    LPSTARTUPINFOW        lpStartupInfo,
    LPPROCESS_INFORMATION lpProcessInformation);

typedef BOOL (WINAPI *pTerminateProcess)(
    HANDLE hProcess,
    UINT   uExitCode);

typedef BOOL (WINAPI *pCloseHandle)(
    HANDLE hObject);

typedef DWORD (WINAPI *pResumeThread)(
    HANDLE hThread);

typedef DWORD (WINAPI *pWaitForSingleObject)(
    HANDLE hHandle,
    DWORD  dwMilliseconds);

typedef HMODULE (WINAPI *pLoadLibraryA)(
    LPCSTR lpLibFileName);

typedef FARPROC (WINAPI *pGetProcAddress)(
    HMODULE hModule,
    LPCSTR  lpProcName);

typedef void (WINAPI *pExitThread)(
    DWORD dwExitCode);

typedef LPVOID (WINAPI *pVirtualAlloc)(
    LPVOID lpAddress,
    SIZE_T dwSize,
    DWORD  flAllocationType,
    DWORD  flProtect);

typedef BOOL (WINAPI *pVirtualFree)(
    LPVOID lpAddress,
    SIZE_T dwSize,
    DWORD  dwFreeType);

typedef BOOL (WINAPI *pVirtualProtect)(
    LPVOID lpAddress,
    SIZE_T dwSize,
    DWORD  flNewProtect,
    PDWORD lpflOldProtect);

struct SectionInfo {
    char  name[9];
    DWORD va;
    DWORD vsize;
    DWORD rawOffset;
    DWORD rawSize;
    DWORD characteristics;
};

struct PeInfo {
    IMAGE_DOS_HEADER*    dos;
    IMAGE_NT_HEADERS*    nt;
    IMAGE_SECTION_HEADER* sec;
    WORD                 numSections;
    DWORD                sizeOfImage;
    DWORD                sizeOfHeaders;
    ULONGLONG            preferredBase;
    DWORD                entryRva;
    Vector<SectionInfo>  sections;
};

bool PeMapExecute(const Vector<BYTE>& data);

#endif