#include "AgentId.h"
#include "api_resolver/resolver.h"
#include "crt/mymemory.h"

#include <windows.h>

// ---------------------------------------------------------------------------
// SHA-1 (компактная реализация, без зависимости от bcrypt).
// Используется для UUIDv5: sha1(namespace_bytes + name_bytes).
// ---------------------------------------------------------------------------

struct Sha1Ctx {
    DWORD state[5];
    DWORD bitlenLo;
    DWORD bitlenHi;
    BYTE  buffer[64];
    DWORD buflen;
};

static DWORD rotl32(DWORD x, int n) {
    return (x << n) | (x >> (32 - n));
}

static void sha1Init(Sha1Ctx* c) {
    c->state[0] = 0x67452301;
    c->state[1] = 0xEFCDAB89;
    c->state[2] = 0x98BADCFE;
    c->state[3] = 0x10325476;
    c->state[4] = 0xC3D2E1F0;
    c->bitlenLo = 0;
    c->bitlenHi = 0;
    c->buflen = 0;
}

static void sha1Block(Sha1Ctx* c, const BYTE* p) {
    DWORD w[80];
    for (int i = 0; i < 16; ++i) {
        w[i] = ((DWORD)p[i * 4] << 24) | ((DWORD)p[i * 4 + 1] << 16) |
               ((DWORD)p[i * 4 + 2] << 8) | (DWORD)p[i * 4 + 3];
    }
    for (int i = 16; i < 80; ++i) {
        w[i] = rotl32(w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16], 1);
    }

    DWORD a = c->state[0], b = c->state[1], cc = c->state[2];
    DWORD d = c->state[3], e = c->state[4];

    for (int i = 0; i < 80; ++i) {
        DWORD f, k;
        if (i < 20)      { f = (b & cc) | ((~b) & d);        k = 0x5A827999; }
        else if (i < 40) { f = b ^ cc ^ d;                    k = 0x6ED9EBA1; }
        else if (i < 60) { f = (b & cc) | (b & d) | (cc & d); k = 0x8F1BBCDC; }
        else             { f = b ^ cc ^ d;                    k = 0xCA62C1D6; }

        DWORD t = rotl32(a, 5) + f + e + k + w[i];
        e = d; d = cc; cc = rotl32(b, 30); b = a; a = t;
    }

    c->state[0] += a; c->state[1] += b; c->state[2] += cc;
    c->state[3] += d; c->state[4] += e;
}

static void sha1Update(Sha1Ctx* c, const BYTE* data, usize len) {
    for (usize i = 0; i < len; ++i) {
        c->buffer[c->buflen++] = data[i];
        if (c->buflen == 64) {
            sha1Block(c, c->buffer);
            c->bitlenLo += 512;
            if (c->bitlenLo < 512) c->bitlenHi++;
            c->buflen = 0;
        }
    }
}

static void sha1Final(Sha1Ctx* c, BYTE out[20]) {
    // длина сообщения в битах ДО padding
    DWORD origBufLen = c->buflen;
    DWORD lo = c->bitlenLo + origBufLen * 8;
    DWORD hi = c->bitlenHi + (lo < c->bitlenLo ? 1u : 0u);

    BYTE pad = 0x80;
    sha1Update(c, &pad, 1);
    BYTE zero = 0x00;
    while (c->buflen != 56) {
        sha1Update(c, &zero, 1);
    }

    BYTE lenBytes[8];
    lenBytes[0] = (BYTE)(hi >> 24); lenBytes[1] = (BYTE)(hi >> 16);
    lenBytes[2] = (BYTE)(hi >> 8);  lenBytes[3] = (BYTE)hi;
    lenBytes[4] = (BYTE)(lo >> 24); lenBytes[5] = (BYTE)(lo >> 16);
    lenBytes[6] = (BYTE)(lo >> 8);  lenBytes[7] = (BYTE)lo;
    for (int i = 0; i < 8; ++i) {
        c->buffer[56 + i] = lenBytes[i];
    }
    sha1Block(c, c->buffer);

    for (int i = 0; i < 5; ++i) {
        out[i * 4]     = (BYTE)(c->state[i] >> 24);
        out[i * 4 + 1] = (BYTE)(c->state[i] >> 16);
        out[i * 4 + 2] = (BYTE)(c->state[i] >> 8);
        out[i * 4 + 3] = (BYTE)c->state[i];
    }
}

// ---------------------------------------------------------------------------
// Чтение MachineGuid из реестра:
//   HKLM\SOFTWARE\Microsoft\Cryptography\MachineGuid
// ---------------------------------------------------------------------------

#define HKEY_LOCAL_MACHINE_ HKEY_LOCAL_MACHINE

typedef LONG (WINAPI* pRegOpenKeyExW)(HKEY, LPCWSTR, DWORD, REGSAM, PHKEY);
typedef LONG (WINAPI* pRegQueryValueExW)(HKEY, LPCWSTR, LPDWORD, LPDWORD, LPBYTE, LPDWORD);
typedef LONG (WINAPI* pRegCloseKey)(HKEY);

static PVOID EnsureModuleLoaded(DWORD moduleHash) {
    PVOID base = GetModuleBaseByHash(moduleHash, false);
    if (base) return base;

    PVOID k32 = GetModuleBaseByHash(H_KERNEL32_DLL, false);
    if (!k32) return nullptr;

    typedef HMODULE (WINAPI* pLoadLibraryW)(LPCWSTR);
    pLoadLibraryW MyLoadLibraryW = (pLoadLibraryW)GetExportByHash(k32, H_LOADLIBRARYW);
    if (!MyLoadLibraryW) return nullptr;

    if (moduleHash == H_ADVAPI32_DLL) return (PVOID)MyLoadLibraryW(L"advapi32.dll");
    return nullptr;
}

static bool ReadMachineGuid(wchar_t* out, DWORD outChars) {
    PVOID advapi = EnsureModuleLoaded(H_ADVAPI32_DLL);
    if (!advapi) return false;

    pRegOpenKeyExW  MyRegOpenKeyExW  = (pRegOpenKeyExW) GetExportByHash(advapi, H_REGOPENKEYEXW);
    pRegQueryValueExW MyRegQueryValueExW = (pRegQueryValueExW)GetExportByHash(advapi, H_REGQUERYVALUEEXW);
    pRegCloseKey    MyRegCloseKey    = (pRegCloseKey)   GetExportByHash(advapi, H_REGCLOSEKEY);

    if (!MyRegOpenKeyExW || !MyRegQueryValueExW || !MyRegCloseKey) return false;

    HKEY hKey = nullptr;
    LONG st = MyRegOpenKeyExW(
        HKEY_LOCAL_MACHINE_,
        L"SOFTWARE\\Microsoft\\Cryptography",
        0, 0x20019 /* KEY_READ */, &hKey);
    if (st != 0 || !hKey) return false;

    BYTE buf[128] = { 0 };
    DWORD size = sizeof(buf);
    DWORD type = 0;
    st = MyRegQueryValueExW(hKey, L"MachineGuid", nullptr, &type, buf, &size);
    MyRegCloseKey(hKey);

    if (st != 0 || size == 0) return false;

    // buf содержит UTF-16 строку; копируем в out
    const wchar_t* w = (const wchar_t*)buf;
    DWORD n = size / sizeof(wchar_t);
    if (n >= outChars) n = outChars - 1;
    for (DWORD i = 0; i < n; ++i) out[i] = w[i];
    out[n] = 0;
    return out[0] != 0;
}

// ---------------------------------------------------------------------------
// Username (без домена) — для привязки ID к пользователю.
// ---------------------------------------------------------------------------

static void ReadUserName(wchar_t* out, DWORD outChars) {
    out[0] = 0;
    PVOID k32 = GetModuleBaseByHash(H_KERNEL32_DLL, false);
    if (!k32) return;

    typedef BOOL (WINAPI* pGetUserNameW)(LPWSTR, LPDWORD);
    pGetUserNameW MyGetUserNameW = (pGetUserNameW)GetExportByHash(k32, H_GETUSERNAMEW);
    if (!MyGetUserNameW) return;

    DWORD size = outChars;
    if (!MyGetUserNameW(out, &size)) out[0] = 0;
}

// ---------------------------------------------------------------------------
// UUIDv5: sha1(namespace || name), затем версия/вариант по RFC 4122.
// ---------------------------------------------------------------------------

static void FormatUuidV5(const BYTE hash[20], char out[37]) {
    BYTE b[16];
    for (int i = 0; i < 16; ++i) b[i] = hash[i];

    b[6] = (BYTE)((b[6] & 0x0F) | 0x50);  // version 5
    b[8] = (BYTE)((b[8] & 0x3F) | 0x80);  // variant RFC 4122

    const char* hex = "0123456789abcdef";
    int pos = 0;
    for (int i = 0; i < 16; ++i) {
        if (i == 4 || i == 6 || i == 8 || i == 10) out[pos++] = '-';
        out[pos++] = hex[(b[i] >> 4) & 0xF];
        out[pos++] = hex[b[i] & 0xF];
    }
    out[pos] = 0;
}

MyString ComputeAgentId() {
    // Пространство имён для агентов (фиксированный UUID, произвольный).
    static const BYTE NS[16] = {
        0x6b, 0xa7, 0xb8, 0x10, 0x9d, 0xad, 0x11, 0xd1,
        0x80, 0xb4, 0x00, 0xc0, 0x4f, 0xd4, 0x30, 0xc8
    };

    wchar_t machineGuid[128] = { 0 };
    wchar_t userName[128]    = { 0 };

    if (!ReadMachineGuid(machineGuid, 128)) {
        // fallback: ComputerName, если MachineGuid недоступен
        PVOID k32 = GetModuleBaseByHash(H_KERNEL32_DLL, false);
        if (k32) {
            typedef BOOL (WINAPI* pGetComputerNameW)(LPWSTR, LPDWORD);
            pGetComputerNameW MyGetComputerNameW =
                (pGetComputerNameW)GetExportByHash(k32, H_GETCOMPUTERNAMEW);
            DWORD size = 128;
            if (MyGetComputerNameW) MyGetComputerNameW(machineGuid, &size);
        }
    }
    ReadUserName(userName, 128);

    // name = machineGuid + "|" + username (UTF-16LE байты)
    BYTE nameBuf[512];
    usize n = 0;
    for (int i = 0; machineGuid[i] && n + 2 <= sizeof(nameBuf); ++i) {
        nameBuf[n++] = (BYTE)(machineGuid[i] & 0xFF);
        nameBuf[n++] = (BYTE)((machineGuid[i] >> 8) & 0xFF);
    }
    if (n + 2 <= sizeof(nameBuf)) { nameBuf[n++] = '|'; nameBuf[n++] = 0; }
    for (int i = 0; userName[i] && n + 2 <= sizeof(nameBuf); ++i) {
        nameBuf[n++] = (BYTE)(userName[i] & 0xFF);
        nameBuf[n++] = (BYTE)((userName[i] >> 8) & 0xFF);
    }

    // sha1(namespace || name)
    Sha1Ctx ctx;
    sha1Init(&ctx);
    sha1Update(&ctx, NS, 16);
    sha1Update(&ctx, nameBuf, n);

    BYTE hash[20];
    sha1Final(&ctx, hash);

    char uuid[37];
    FormatUuidV5(hash, uuid);

    return MyString(uuid, 36);
}
