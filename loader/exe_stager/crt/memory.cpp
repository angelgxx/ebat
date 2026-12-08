#include "mymemory.h"
#include <windows.h>

typedef unsigned long long uptr;

inline void* operator new(usize, void* ptr) noexcept { return ptr; }
inline void operator delete(void*, void*) noexcept {}

void* my_memcpy(void* dest, const void* src, usize n)
{
    auto* d = static_cast<unsigned char*>(dest);
    auto* s = static_cast<const unsigned char*>(src);

    for (usize i = 0; i < n; ++i)
        d[i] = s[i];

    return dest;
}

void* my_memmove(void* dest, const void* src, usize n)
{
    auto* d = static_cast<unsigned char*>(dest);
    auto* s = static_cast<const unsigned char*>(src);

    if (dest == src || n == 0)
        return dest;

    auto da = reinterpret_cast<uptr>(dest);
    auto sa = reinterpret_cast<uptr>(src);

    if (da < sa || da - sa >= n)
    {
        for (usize i = 0; i < n; ++i)
            d[i] = s[i];
    }
    else
    {
        for (usize i = n; i > 0; --i)
            d[i - 1] = s[i - 1];
    }

    return dest;
}

int my_memcmp(const void* lhs, const void* rhs, usize n)
{
    auto* a = static_cast<const unsigned char*>(lhs);
    auto* b = static_cast<const unsigned char*>(rhs);

    for (usize i = 0; i < n; ++i)
    {
        if (a[i] != b[i])
            return static_cast<int>(a[i]) -
                   static_cast<int>(b[i]);
    }

    return 0;
}

void* my_malloc(usize size)
{
    if (size == 0)
        return nullptr;

    return HeapAlloc(GetProcessHeap(), 0, size);
}

void my_free(void* ptr)
{
    if (ptr)
        HeapFree(GetProcessHeap(), 0, ptr);
}
