#include <iostream>
#include <windows.h>

extern "C" void SpoofCall(
    void* targetFunc,
    DWORD argCount,
    void* fakeRetAddr,
    ...
);

// Находим адрес gadget'а "ret" (0xC3) в ntdll
static void* FindRetGadget() {
    HMODULE hNtdll = GetModuleHandleW(L"ntdll.dll");
    if (!hNtdll) return nullptr;

    auto* pDos = (PIMAGE_DOS_HEADER)hNtdll;
    auto* pNt  = (PIMAGE_NT_HEADERS)((BYTE*)hNtdll + pDos->e_lfanew);

    auto* pSec = IMAGE_FIRST_SECTION(pNt);
    for (WORD i = 0; i < pNt->FileHeader.NumberOfSections; i++) {
        if (memcmp(pSec[i].Name, ".text", 5) == 0) {
            BYTE* start = (BYTE*)hNtdll + pSec[i].VirtualAddress;
            BYTE* end   = start + pSec[i].Misc.VirtualSize;

            for (BYTE* p = start; p < end; p++) {
                if (*p == 0xC3) return (void*)p;
            }
        }
    }
    return nullptr;
}

static int g_result = 0;

static DWORD WINAPI ThreadProc(LPVOID) {
    g_result = 123;
    return 0;
}

int main() {
    setvbuf(stdout, nullptr, _IONBF, 0);

    void* retGadget = FindRetGadget();
    if (!retGadget) {
        printf("[!] ret gadget not found\n");
        return 1;
    }
    printf("[+] ret gadget: %p\n", retGadget);

    // --- Тест 1: Sleep(1000) через SpoofCall (1 аргумент) ---
    printf("[*] SpoofCall(Sleep, 1, gadget, 1000)\n");
    DWORD t1 = GetTickCount();
    SpoofCall((void*)&Sleep, 1, retGadget, (void*)1000);
    DWORD t2 = GetTickCount();
    printf("[+] Sleep done, elapsed=%lu ms\n", t2 - t1);

    // --- Тест 2: MessageBoxW (4 аргумента) ---
    printf("[*] SpoofCall(MessageBoxW, 4, gadget, ...)\n");
    SpoofCall((void*)&MessageBoxW, 4, retGadget,
              (void*)NULL,
              (void*)L"SpoofCall works",
              (void*)L"test",
              (void*)MB_OK);

    // --- Тест 3: CreateThread (6 аргументов) ---
    printf("[*] SpoofCall(CreateThread, 6, gadget, ...)\n");
    HANDLE hThread = NULL;
    SpoofCall((void*)&CreateThread, 6, retGadget,
              (void*)NULL,
              (void*)0,
              (void*)&ThreadProc,
              (void*)NULL,
              (void*)0,
              (void*)&hThread);

    if (hThread) {
        WaitForSingleObject(hThread, INFINITE);
        CloseHandle(hThread);
        printf("[+] thread done, g_result=%d\n", g_result);
    } else {
        printf("[!] CreateThread failed\n");
    }

    printf("[+] EXIT\n");
    return 0;
}