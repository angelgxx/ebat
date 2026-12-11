#pragma once
#include <windows.h>

// Ekko-style sleep obfuscation (timer-queue based).
// Only active when the beacon runs as a standalone module (non-reflective);
// InitEkko() returns false otherwise and EkkoSleep() falls back to Sleep().

bool InitEkko();
void EkkoSleep(DWORD sleepMs);
