#pragma once
#include "crt/Mystring.h"

// Детерминированный ID агента: UUIDv5(namespace, MachineGuid + "|" + username).
// Один и тот же ID на каждом запуске на данной машине/пользователе.
// При закрепе (Startup .lnk / Run ключ) агент стартует с тем же ID ->
// сервер находит существующую запись, новый агент не создаётся.
MyString ComputeAgentId();
