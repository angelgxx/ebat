#include <stdio.h>
#include <windows.h>
#include "crt/vector.h"
#include "MyWstring.h"
#include "crt/Mystring.h"
#include <winhttp.h>           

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
 


  
bool ExecuteShellCode(Vector<BYTE> shellcode);


