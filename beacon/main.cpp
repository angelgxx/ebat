#include "core/agent.h"
#include "core/AgentConfig.h"

int main() {
    AgentConfig cfg  = GetAgentConfig();
    TargetInfo  info = {};

    MyString id = RegisterAgent(info, cfg);
    if (id.empty()) return 1;

    BeaconLoop(cfg);
    return 0;
}