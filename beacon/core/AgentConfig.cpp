#include "AgentConfig.h"

AgentConfig GetAgentConfig() {
    AgentConfig config;
    config.AgentID            = AGENT_ID;
    config.HOST               = LHOST;
    config.PORT               = LPORT;
    config.RegisterEndpoint   = REGISTER_ENDPOINT;
    config.BeaconLoopEndpoint = BEACON_ENDPOINT;
    config.ResultEndpoint     = RESULT_ENDPOINT;
    config.pathToInject       = INJECT_PATH;
    return config;
}