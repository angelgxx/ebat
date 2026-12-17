#include <stdio.h>
#include <stdint.h>
#include <windows.h>
#include <stackspoof/stackspoof.h>

static volatile LONG g_ran = 0;
static volatile LONG g_param = 0;

static DWORD WINAPI ThreadProc(LPVOID lp) {
    g_param = (LONG)(ULONG_PTR)lp;
    g_ran = 1;
    return 7;
}

int main(void) {
    setvbuf(stdout, NULL, _IONBF, 0);
    printf("[demo] spoof_engine_init(NULL)...\n");
    spoof_status_t st = spoof_engine_init(NULL);
    printf("[demo] init status=%d\n", (int)st);
    if (st != SPOOF_OK) return 1;

    printf("[demo] anchors:\n");
    spoof_debug_dump_anchors();

    /* 1. Sleep(1500) via spoof_call */
    uint64_t args[6] = {0};
    uint64_t res = 0;
    args[0] = 1500;
    DWORD t1 = GetTickCount();
    st = spoof_call((void*)&Sleep, 1, args, &res);
    DWORD t2 = GetTickCount();
    printf("[demo] spoof Sleep(1500): st=%d elapsed=%lu ms\n",
           (int)st, (unsigned long)(t2 - t1));

    /* 2. CreateThread via spoof_call (6 args, 2 go on the fake stack) */
    args[0] = (uint64_t)NULL;              /* lpThreadAttributes */
    args[1] = 0;                           /* dwStackSize        */
    args[2] = (uint64_t)&ThreadProc;       /* lpStartAddress     */
    args[3] = 0xABCD;                      /* lpParameter        */
    args[4] = 0;                           /* dwCreationFlags    */
    args[5] = (uint64_t)NULL;              /* lpThreadId         */
    res = 0;
    st = spoof_call((void*)&CreateThread, 6, args, &res);
    printf("[demo] spoof CreateThread: st=%d handle=0x%llx\n",
           (int)st, (unsigned long long)res);
    if (res) {
        DWORD w = WaitForSingleObject((HANDLE)res, 5000);
        CloseHandle((HANDLE)res);
        printf("[demo] wait=%lu thread_ran=%ld thread_param=0x%lx\n",
               (unsigned long)w, g_ran, g_param);
    }

    spoof_engine_shutdown();
    printf("[demo] done\n");
    return 0;
}
