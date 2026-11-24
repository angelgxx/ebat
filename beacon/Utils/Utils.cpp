#include "Utils.hpp"
#include "crt/mymemory.h"

MyString WStringToString(const MyWString& wstr) {
    if (wstr.empty()) return MyString();

    int required = WideCharToMultiByte(
        CP_UTF8, 0, wstr.c_str(), (int)wstr.size(),
        nullptr, 0, nullptr, nullptr
    );
    if (required <= 0) return MyString();

    char* buffer = static_cast<char*>(my_malloc((usize)required + 1));
    if (!buffer) return MyString();

    int written = WideCharToMultiByte(
        CP_UTF8, 0, wstr.c_str(), (int)wstr.size(),
        buffer, required, nullptr, nullptr
    );
    if (written <= 0) {
        my_free(buffer);
        return MyString();
    }

    buffer[written] = '\0';
    MyString result(buffer, (usize)written);
    my_free(buffer);
    return result;
}
