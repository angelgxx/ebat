#pragma once

#include <windows.h>
#include "crt/Mystring.h"
#include <wininet.h>

 
#define AGENT_ID "1ef17111-ac7d-422d-b59d-6c6a47358fd7"

#define LHOST L"192.168.0.104"
#define LPORT 8443

struct AgentConfig {
    MyString AgentID;
    const wchar_t* HOST;
    INTERNET_PORT PORT;
};


AgentConfig GetAgentConfig();