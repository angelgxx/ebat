#include "AgentConfig.h"
#include <windows.h>




AgentConfig GetAgentConfig(){
    AgentConfig config;
    config.AgentID = AGENT_ID;
    config.HOST = LHOST;
    config.PORT = LPORT;
    return config;
}