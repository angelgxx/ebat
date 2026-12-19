#include "crt/Mystring.h"
#include "GetTargetInfo.h"
#include "AgentConfig.h"

MyString RegisterAgent(TargetInfo &info, AgentConfig &cfg);
bool sendBeacon(AgentConfig &cfg, bool &unknown);

bool ReportResult(AgentConfig &cfg);
void BeaconLoop(AgentConfig &cfg);
