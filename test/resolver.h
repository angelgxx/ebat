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
#define H_GETPROCADDRESS                         0x82172F7F
#define H_CREATETHREAD                           0xE819B491
#define H_CREATEMUTEXW                           0xD8B1F283
#define H_GETLASTERROR                           0xD0BFC743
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
#define H_GETCOMPUTERNAMEW                       0x1F2CBC4C
#define H_EXITTHREAD                             0x46C28C97
#define H_GETUSERNAMEW                           0x4C0087DC
#define H_GETCURRENTPROCESS                      0x2D188187
#define H_WAITFORDEBUGEVENT                      0x892CE42A
#define H_CONTINUEDEBUGEVENT                     0xDE526D53
#define H_DEBUGACTIVEPROCESSSTOP                 0xDEE5880D
#define H_CREATEPIPE                             0x1BF19F27
#define H_READFILE                               0xF94DC161
#define H_WRITEFILE                              0xF5DC98F0
#define H_PEEKNAMEDPIPE                          0x107167FD
#define H_CREATEPROCESSA                         0x9EF6FE79
#define H_SETHANDLEINFORMATION                   0xFCA2E263
#define H_INITIALIZECRITICALSECTION              0xDCB0FC17
#define H_ENTERCRITICALSECTION                   0x4D89D3A3
#define H_LEAVECRITICALSECTION                   0x210F0D32
#define H_DELETECRITICALSECTION                  0x575B63D8
#define H_SLEEP                                  0x105CF61E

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

#define H_ENUMDISPLAYSETTINGS                    0x301D5C41
#define H_ENUMDISPLAYSETTINGSA                   0x33C8E4C2

#define H_BCRYPTOPENALGORITHMPROVIDER            0x82A5587D
#define H_BCRYPTCLOSEALGORITHMPROVIDER           0xF873D261
#define H_BCRYPTSETPROPERTY                      0xFEB6DF6A
#define H_BCRYPTGENERATESYMMETRICKEY             0xB2D00BCA
#define H_BCRYPTDESTROYKEY                       0xEBFBE94C
#define H_BCRYPTDECRYPT                          0x12A01C94

#define H_OPENPROCESSTOKEN                       0x6CCF48F7
#define H_GETTOKENINFORMATION                    0xDC5CAB8C
#define H_REGOPENKEYEXW                          0xBF238812
#define H_REGQUERYVALUEEXW                       0x6656E1CA
#define H_REGCLOSEKEY                            0xA73D0362

#define H_NTALLOCATEVIRTUALMEMORY                0xC66D2FCC
#define H_RTLGETVERSION                          0x491E967D
#define H_NTWRITEVIRTUALMEMORY                   0x1423FC12
#define H_NTPROTECTVIRTUALMEMORY                 0x191EC748
#define H_NTCREATETHREADEX                       0x41F2B1B0
#define H_NTQUEUEAPCTHREAD                       0x9D4046B8
#define H_NTCLOSE                                0x2D18BB7D
#define H_NTDELAYEXECUTION                       0x888318AA
#define H_ETWEVENTWRITE                          0x941F3482

#define H_REFLECTIVELOADER                       0x78147205

#define H_GETMODULEHANDLEW                       0x6BE2C3EE // GetModuleHandleW
#define H_GETCURRENTTHREAD                       0x9D640920 // GetCurrentThread
#define H_VIRTUALPROTECT                         0x8B9EBDCD // VirtualProtect
#define H_QUEUEUSERAPC                           0x3474955D // QueueUserAPC

#define H_NTCONTINUE                             0x8197216C // NtContinue
#define H_SYSTEMFUNCTION032                      0xD3A21DC5 // SystemFunction032
#define H_CRYPTBASE_DLL                          0x3074557C // cryptbase.dll
#define H_CREATETIMERQUEUETIMER                  0x1F94D320 // CreateTimerQueueTimer
#define H_SETEVENT                               0x11FC6813 // SetEvent
#define H_CREATEEVENTW                           0xC612B212 // CreateEventW
#define H_CREATETIMERQUEUE                       0x101BB45F // CreateTimerQueue
#define H_RTLCAPTURECONTEXT                      0xD9BEFB30 // RtlCaptureContext
                                                                                    

PVOID GetExportByHash(PVOID moduleBase, DWORD funcHash);
PVOID GetModuleBaseByHash(DWORD moduleHash, bool searchFullPath = false);
