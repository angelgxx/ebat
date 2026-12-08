#ifndef MY_STRING_H
#define MY_STRING_H

#include "mymemory.h"

typedef unsigned long long usize;

class MyString
{
private:
    char* data_;
    usize size_;
    usize capacity_;

    void copyFrom(const char* str, usize length);

public:
    MyString();
    MyString(const char* str);
    MyString(const char* str, usize length);
    MyString(const MyString& other);
    MyString(MyString&& other);

    ~MyString();

    MyString& operator=(const MyString& other);
    MyString& operator=(MyString&& other);

    usize size() const;
    usize capacity() const;
    bool empty() const;
    const char* c_str() const;

    char& operator[](usize index);
    const char& operator[](usize index) const;

    void clear();
    void append(const char* str);
    void append(const MyString& str);
    void append(const char* str, usize len);

    friend bool operator==(const MyString& a, const MyString& b);
    friend bool operator!=(const MyString& a, const MyString& b);
};

#endif
