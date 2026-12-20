#include "mymemory.h"
#include <windows.h>
#include "api_resolver/resolver.h"
#include "evasion/spoof/spoof_beacon.h"

typedef unsigned long long uptr;

typedef HANDLE (WINAPI* pGetProcessHeap)();
typedef LPVOID (WINAPI* pHeapAlloc)(HANDLE, DWORD, SIZE_T);
typedef BOOL   (WINAPI* pHeapFree)(HANDLE, DWORD, LPVOID);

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

    PVOID k32 = GetModuleBaseByHash(H_KERNEL32_DLL, false);
    if (!k32) return nullptr;

    pGetProcessHeap MyGetProcessHeap = (pGetProcessHeap)GetExportByHash(k32, H_GETPROCESSHEAP);
    pHeapAlloc      MyHeapAlloc      = (pHeapAlloc)     GetExportByHash(k32, H_HEAPALLOC);
    if (!MyGetProcessHeap || !MyHeapAlloc) return nullptr;

    HANDLE heap = (HANDLE)SpoofV(MyGetProcessHeap);
    return (PVOID)SpoofV(MyHeapAlloc, heap, 0, size);
}

void my_free(void* ptr)
{
    if (!ptr) return;

    PVOID k32 = GetModuleBaseByHash(H_KERNEL32_DLL, false);
    if (!k32) return;

    pGetProcessHeap MyGetProcessHeap = (pGetProcessHeap)GetExportByHash(k32, H_GETPROCESSHEAP);
    pHeapFree       MyHeapFree       = (pHeapFree)      GetExportByHash(k32, H_HEAPFREE);
    if (!MyGetProcessHeap || !MyHeapFree) return;

    HANDLE heap = (HANDLE)SpoofV(MyGetProcessHeap);
    (void)SpoofV(MyHeapFree, heap, 0, ptr);
}
