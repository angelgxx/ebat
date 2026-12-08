#ifndef STEGANOGRAPHY_H
#define STEGANOGRAPHY_H

#include <windows.h>
#include "crt/vector.h"
#include "crt/Mystring.h"

struct ImageInfo {
    Vector<BYTE> ImageBlob;
    Vector<BYTE> shellcode;
};

ImageInfo GetImage(const wchar_t* url);
ImageInfo ExtractShellCode(const Vector<BYTE>& ImageBlob);

#endif
