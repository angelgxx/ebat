#pragma once

#include <windows.h>

typedef HANDLE (WINAPI* pCreateThread)(
    LPSECURITY_ATTRIBUTES, SIZE_T, LPTHREAD_START_ROUTINE, LPVOID, DWORD, LPDWORD);

#define H_KERNEL32_DLL                           0x7040EE75
#define H_WINHTTP_DLL                            0x920E337D
#define H_BCRYPT_DLL                             0x730076C3
#define H_CRYPT32_DLL                            0x12956686
#define H_NTDLL_DLL                              0x22D3B5ED
#define H_USER32_DLL                             0x5A6BD3F3
#define H_ADVAPI32_DLL                           0x67208A49

#define H_LOADLIBRARYW                           0x06663971
#define H_LOADLIBRARYA                           0x0666395B
#define H_GETCURRENTTHREAD                       0x9D640920
#define H_GETTHREADCONTEXT                       0xFD705422
#define H_SETTHREADCONTEXT                       0x8FEE1AAE
#define H_GETPROCADDRESS                         0x82172F7F
#define H_CREATETHREAD                           0xE819B491
#define H_CREATEMUTEXW                           0xD8B1F283
#define H_GETLASTERROR                           0xD0BFC743
#define H_GETMODULEHANDLEW                       0x6BE2C3EE
#define H_GETCURRENTTHREADID                     0x868ADF0D
#define H_GETCURRENTPROCESSID                    0xD53F0D34
#define H_OPENTHREAD                             0x4C63EFCF
#define H_SUSPENDTHREAD                          0xC27D969F
#define H_THREAD32FIRST                          0x8128DA8A
#define H_THREAD32NEXT                           0x87CF4221
#define H_CREATEREMOTETHREAD                     0xD6057BBD
#define H_GETPROCESSHEAP                         0xDA077562
#define H_HEAPALLOC                              0xB1CE974E
#define H_HEAPFREE                               0xBF94BC05
#define H_GETSYSTEMTIMEASFILETIME                0x48FE2CFC
#define H_GETFULLPATHNAMEW                       0x397C069D
#define H_GETTICKCOUNT64                         0x14332483
#define H_SLEEP                                  0x105CF61E
#define H_GETCURSORPOS                           0xDEE9F6F5
#define H_WAITFORSINGLEOBJECT                    0xDA18E23A
#define H_CLOSEHANDLE                            0x2EAC8647
#define H_OPENPROCESS                            0xBC153E16
#define H_GETEXITCODETHREAD                      0x419E74D2
#define H_VIRTUALFREE                            0x1238036E
#define H_CREATETOOLHELP32SNAPSHOT               0x8EB2CEF5
#define H_PROCESS32FIRSTW                        0x95229348
#define H_PROCESS32NEXTW                         0xFD51A8DF
#define H_CREATEPROCESSW                         0x9EF6FE8F
#define H_TERMINATEPROCESS                       0x869B5BAD
#define H_RESUMETHREAD                           0xDD26EAAE
#define H_WAITFORDEBUGEVENT                      0x892CE42A
#define H_CONTINUEDEBUGEVENT                     0xDE526D53
#define H_DEBUGACTIVEPROCESSSTOP                 0xDEE5880D
#define H_ADDVECTOREDEXCEPTIONHANDLER            0xAA100957
#define H_REMOVEVECTOREDEXCEPTIONHANDLER         0xFED69FFC

#define H_WINHTTPOPEN                            0x92320A45
#define H_WINHTTPCONNECT                         0x252835DD
#define H_WINHTTPOPENREQUEST                     0x6147F64E
#define H_WINHTTPSENDREQUEST                     0x28143726
#define H_WINHTTPRECEIVERESPONSE                 0x766AB9A5
#define H_WINHTTPREADDATA                        0x813B7169
#define H_WINHTTPCLOSEHANDLE                     0x580FC555
#define H_WINHTTPSETOPTION                       0xEE44B578

#define H_CRYPTBINARYTOSTRINGA                   0x50502017
#define H_CRYPTSTRINGTOBINARYA                   0xE4237217

#define H_BCRYPTOPENALGORITHMPROVIDER            0x82A5587D
#define H_BCRYPTCLOSEALGORITHMPROVIDER           0xF873D261
#define H_BCRYPTSETPROPERTY                      0xFEB6DF6A
#define H_BCRYPTGENERATESYMMETRICKEY             0xB2D00BCA
#define H_BCRYPTDESTROYKEY                       0xEBFBE94C
#define H_BCRYPTDECRYPT                          0x12A01C94

#define H_NTALLOCATEVIRTUALMEMORY                0xC66D2FCC
#define H_NTWRITEVIRTUALMEMORY                   0x1423FC12
#define H_NTPROTECTVIRTUALMEMORY                 0x191EC748
#define H_NTCREATETHREADEX                       0x41F2B1B0
#define H_NTQUEUEAPCTHREAD                       0x9D4046B8
#define H_ETWEVENTWRITE                          0x941F3482
#define H_NTCLOSE                                0x2D18BB7D
#define H_NTDELAYEXECUTION                       0x888318AA
#define H_RTLADDVECTOREDEXCEPTIONHANDLER         0xFAB53C49
#define H_RTLREMOVEVECTOREDEXCEPTIONHANDLER      0xE54B45AE

#define H_REFLECTIVELOADER                       0x78147205
#define H_AMSISCANBUFFER                         0x5DFB3DEE

typedef PVOID (WINAPI *pAddVectoredExceptionHandler)(ULONG, PVECTORED_EXCEPTION_HANDLER);

typedef ULONG (WINAPI *pRemoveVectoredExceptionHandler)(PVOID);

typedef HANDLE (WINAPI *pGetCurrentThread)();

typedef BOOL (WINAPI *pGetThreadContext)(HANDLE, LPCONTEXT);

PVOID GetExportByHash(PVOID moduleBase, DWORD funcHash);
PVOID GetModuleBaseByHash(DWORD moduleHash, bool searchFullPath = false);
