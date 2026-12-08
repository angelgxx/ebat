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

TargetInfo GetWinVersion();
TargetInfo GetTargetInfo();
