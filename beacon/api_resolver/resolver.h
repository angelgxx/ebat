#pragma once

#include <windows.h>

typedef HANDLE (WINAPI* pCreateThread)(
    LPSECURITY_ATTRIBUTES, SIZE_T, LPTHREAD_START_ROUTINE, LPVOID, DWORD, LPDWORD);
// ============================================
// Хеши сгенерированы через djb2
// Скопируй этот блок в api_resolver/resolver.h
// ============================================

// --- DLL ---
#define H_KERNEL32_DLL                           0x7040EE75 // kernel32.dll
#define H_WINHTTP_DLL                            0x920E337D // winhttp.dll
#define H_BCRYPT_DLL                             0x730076C3 // bcrypt.dll
#define H_CRYPT32_DLL                            0x12956686 // crypt32.dll
#define H_NTDLL_DLL                              0x22D3B5ED // ntdll.dll
#define H_USER32_DLL                             0x5A6BD3F3 // user32.dll
#define H_ADVAPI32_DLL                           0x67208A49 // advapi32.dll

// --- KERNEL32 ---
#define H_LOADLIBRARYW                           0x06663971 // LoadLibraryW
#define H_LOADLIBRARYA                           0x0666395B // LoadLibraryA
#define H_GETPROCADDRESS                         0x82172F7F // GetProcAddress
#define H_CREATETHREAD                           0xE819B491 // CreateThread
#define H_WAITFORSINGLEOBJECT                    0xDA18E23A // WaitForSingleObject
#define H_CLOSEHANDLE                            0x2EAC8647 // CloseHandle
#define H_OPENPROCESS                            0xBC153E16 // OpenProcess
#define H_GETEXITCODETHREAD                      0x419E74D2 // GetExitCodeThread
#define H_VIRTUALFREE                            0x1238036E // VirtualFree
#define H_CREATETOOLHELP32SNAPSHOT               0x8EB2CEF5 // CreateToolhelp32Snapshot
#define H_PROCESS32FIRSTW                        0x95229348 // Process32FirstW
#define H_PROCESS32NEXTW                         0xFD51A8DF // Process32NextW
#define H_CREATEPROCESSW                         0x9EF6FE8F // CreateProcessW
#define H_TERMINATEPROCESS                       0x869B5BAD // TerminateProcess
#define H_RESUMETHREAD                           0xDD26EAAE // ResumeThread
#define H_GETCOMPUTERNAMEW                       0x1F2CBC4C // GetComputerNameW
#define H_EXITTHREAD                             0x46C28C97 // ExitThread
#define H_GETUSERNAMEW                           0x4C0087DC // GetUserNameW
#define H_GETCURRENTPROCESS                      0x2D188187 // GetCurrentProcess
#define H_WAITFORDEBUGEVENT                      0x892CE42A // WaitForDebugEvent
#define H_CONTINUEDEBUGEVENT                     0xDE526D53 // ContinueDebugEvent
#define H_DEBUGACTIVEPROCESSSTOP                 0xDEE5880D // DebugActiveProcessStop
#define H_CREATEPIPE                             0x1BF19F27 // CreatePipe
#define H_READFILE                               0xF94DC161 // ReadFile
#define H_WRITEFILE                              0xF5DC98F0 // WriteFile
#define H_PEEKNAMEDPIPE                          0x107167FD // PeekNamedPipe
#define H_CREATEPROCESSA                         0x9EF6FE79 // CreateProcessA
#define H_SETHANDLEINFORMATION                   0xFCA2E263 // SetHandleInformation
#define H_INITIALIZECRITICALSECTION              0xDCB0FC17 // InitializeCriticalSection
#define H_ENTERCRITICALSECTION                   0x4D89D3A3 // EnterCriticalSection
#define H_LEAVECRITICALSECTION                   0x210F0D32 // LeaveCriticalSection
#define H_DELETECRITICALSECTION                  0x575B63D8 // DeleteCriticalSection
#define H_SLEEP                                  0x105CF61E // Sleep

// --- WINHTTP ---
#define H_WINHTTPOPEN                            0x92320A45 // WinHttpOpen
#define H_WINHTTPCONNECT                         0x252835DD // WinHttpConnect
#define H_WINHTTPOPENREQUEST                     0x6147F64E // WinHttpOpenRequest
#define H_WINHTTPSENDREQUEST                     0x28143726 // WinHttpSendRequest
#define H_WINHTTPRECEIVERESPONSE                 0x766AB9A5 // WinHttpReceiveResponse
#define H_WINHTTPREADDATA                        0x813B7169 // WinHttpReadData
#define H_WINHTTPCLOSEHANDLE                     0x580FC555 // WinHttpCloseHandle
#define H_WINHTTPSETOPTION                       0xEE44B578 // WinHttpSetOption

// --- CRYPT32 ---
#define H_CRYPTBINARYTOSTRINGA                   0x50502017 // CryptBinaryToStringA
#define H_CRYPTSTRINGTOBINARYA                   0xE4237217 // CryptStringToBinaryA

#define H_ENUMDISPLAYSETTINGS                    0x301D5C41 // EnumDisplaySettings
#define H_ENUMDISPLAYSETTINGSA                   0x33C8E4C2 // EnumDisplaySettingsA


// --- BCRYPT ---
#define H_BCRYPTOPENALGORITHMPROVIDER            0x82A5587D // BCryptOpenAlgorithmProvider
#define H_BCRYPTCLOSEALGORITHMPROVIDER           0xF873D261 // BCryptCloseAlgorithmProvider
#define H_BCRYPTSETPROPERTY                      0xFEB6DF6A // BCryptSetProperty
#define H_BCRYPTGENERATESYMMETRICKEY             0xB2D00BCA // BCryptGenerateSymmetricKey
#define H_BCRYPTDESTROYKEY                       0xEBFBE94C // BCryptDestroyKey
#define H_BCRYPTDECRYPT                          0x12A01C94 // BCryptDecrypt

// --- ADVAPI32 ---
#define H_OPENPROCESSTOKEN                       0x6CCF48F7 // OpenProcessToken
#define H_GETTOKENINFORMATION                    0xDC5CAB8C // GetTokenInformation
#define H_REGOPENKEYEXW                          0xBF238812 // RegOpenKeyExW
#define H_REGQUERYVALUEEXW                       0x6656E1CA // RegQueryValueExW
#define H_REGCLOSEKEY                            0xA73D0362 // RegCloseKey

// --- NTDLL ---
#define H_NTALLOCATEVIRTUALMEMORY                0xC66D2FCC // NtAllocateVirtualMemory
#define H_RTLGETVERSION                          0x491E967D // RtlGetVersion
#define H_NTWRITEVIRTUALMEMORY                   0x1423FC12 // NtWriteVirtualMemory
#define H_NTPROTECTVIRTUALMEMORY                 0x191EC748 // NtProtectVirtualMemory
#define H_NTCREATETHREADEX                       0x41F2B1B0 // NtCreateThreadEx
#define H_NTQUEUEAPCTHREAD                       0x9D4046B8 // NtQueueApcThread
#define H_NTCLOSE                                0x2D18BB7D // NtClose
#define H_NTDELAYEXECUTION                       0x888318AA // NtDelayExecution
#define H_ETWEVENTWRITE                          0x941F3482 // EtwEventWrite

// --- OTHER ---
#define H_REFLECTIVELOADER                       0x78147205 // ReflectiveLoader


 

PVOID GetExportByHash(PVOID moduleBase, DWORD funcHash);
PVOID GetModuleBaseByHash(DWORD moduleHash, bool searchFullPath = false);