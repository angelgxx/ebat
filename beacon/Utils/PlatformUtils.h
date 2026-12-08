#ifndef PLATFORM_UTILS_H
#define PLATFORM_UTILS_H

#include <windows.h>

void SleepMilliseconds(DWORD milliseconds);
int ClampInt(int value, int minimum, int maximum);

#endif
