#pragma once
#include <windows.h>
#include "crt/Mystring.h"
#include "crt/MyWstring.h"

typedef struct _TargetInfo {
    MyWString Username;
    MyWString ComputerName;
    MyString WindowsVersion;
    bool IsAdministrator = false;
} TargetInfo;

// pRtlGetVersion объявлен внутри .cpp (там же включается <winternl.h>,
// который конфликтует с ReflectiveLoader.h, поэтому не выносим его в заголовок).

TargetInfo GetWinVersion();
TargetInfo GetTargetInfo();