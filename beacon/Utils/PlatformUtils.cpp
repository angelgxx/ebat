#include "PlatformUtils.h"

void SleepMilliseconds(DWORD milliseconds)
{
    ::Sleep(milliseconds);
}

int ClampInt(int value, int minimum, int maximum)
{
    if (value < minimum)
        return minimum;

    if (value > maximum)
        return maximum;

    return value;
}
