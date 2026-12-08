#pragma once
#include <windows.h>
#include "crt/Mystring.h"

bool ShellStart();
bool ShellWrite(const char* cmd, usize len);
bool ShellRead(MyString& out);
bool ShellExec(const char* cmd, usize len, MyString& out);
bool ShellIsRunning();
void ShellStop();
