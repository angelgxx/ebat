#include "AgentConfig.h"
#include "AgentId.h"

AgentConfig GetAgentConfig() {
    AgentConfig config;
    config.AgentID            = ComputeAgentId();
    config.HOST               = LHOST;
    config.PORT               = LPORT;
    config.RegisterEndpoint   = REGISTER_ENDPOINT;
    config.BeaconLoopEndpoint = BEACON_ENDPOINT;
    config.ResultEndpoint     = RESULT_ENDPOINT;
    config.pathToInject       = INJECT_PATH;
    return config;
}
