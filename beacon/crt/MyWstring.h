#ifndef MY_WSTRING_H
#define MY_WSTRING_H

#include "mymemory.h"

typedef unsigned long long usize;
typedef unsigned long ulong;

class MyWString
{
private:
    wchar_t* data_;
    usize size_;

    void copyFrom(const wchar_t* str, usize length);

public:
    MyWString();
    MyWString(const wchar_t* str);
    MyWString(const wchar_t* str, usize length);
    MyWString(const MyWString& other);
    MyWString(MyWString&& other);

    ~MyWString();

    MyWString& operator=(const MyWString& other);
    MyWString& operator=(MyWString&& other);

    usize size() const;
    bool empty() const;
    const wchar_t* c_str() const;

    wchar_t& operator[](usize index);
    const wchar_t& operator[](usize index) const;

    void clear();
    void append(const wchar_t* str);
    void append(const MyWString& str);
    void append(const wchar_t* str, usize len);

    friend bool operator==(const MyWString& a, const MyWString& b);
    friend bool operator!=(const MyWString& a, const MyWString& b);
};

#endif
