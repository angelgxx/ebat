#pragma once
#ifndef ETW_PATCH_H
#define ETW_PATCH_H

#include <windows.h>
 
bool SetHWBP(PVOID Address, int regIndex);

 
LONG WINAPI VEHandler(PEXCEPTION_POINTERS pExceptionInfo);

 
bool etwpatching();

#endif 