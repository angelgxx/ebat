#include <windows.h>
#include "crt/Mystring.h"
#include "api_resolver/resolver.h"
#include <winhttp.h>          // ← ИМЕННО ЭТО НЕ ХВАТАЕТ (INTERNET_PORT, HINTERNET)



typedef HINTERNET (WINAPI *pWinHttpOpen)(
    LPCWSTR, DWORD, LPCWSTR, LPCWSTR, DWORD);

typedef HINTERNET (WINAPI *pWinHttpConnect)(
    HINTERNET, LPCWSTR, INTERNET_PORT, DWORD);

typedef HINTERNET (WINAPI *pWinHttpOpenRequest)(
    HINTERNET, LPCWSTR, LPCWSTR, LPCWSTR, LPCWSTR, LPCWSTR*, DWORD);

typedef BOOL (WINAPI *pWinHttpSendRequest)(
    HINTERNET, LPCWSTR, DWORD, LPVOID, DWORD, DWORD, DWORD_PTR);

typedef BOOL (WINAPI *pWinHttpReceiveResponse)(
    HINTERNET, LPVOID);

typedef BOOL (WINAPI *pWinHttpReadData)(
    HINTERNET, LPVOID, DWORD, LPDWORD);

typedef BOOL (WINAPI *pWinHttpCloseHandle)(
    HINTERNET);


#pragma once
#include <windows.h>
#include <winhttp.h>
#include "crt/Mystring.h"

MyString HttpPost(const wchar_t* HOST, const wchar_t* path,
                  const MyString& data,
                  INTERNET_PORT port, bool secure);


MyString HttpGet(const wchar_t* HOST, const wchar_t* path,
                  INTERNET_PORT port, bool secure);