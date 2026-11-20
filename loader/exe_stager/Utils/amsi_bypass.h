#include <windows.h>
#include <evntprov.h>








LONG WINAPI VEHandler(PEXCEPTION_POINTERS pExceptionInfo);
bool SetHWBP(PVOID address, int regIndex);