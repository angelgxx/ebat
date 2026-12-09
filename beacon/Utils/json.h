#ifndef MY_JSON_H
#define MY_JSON_H

#include <stdint.h>

#include "crt/Mystring.h"
#include "crt/MyWstring.h"
#include "crt/vector.h"

enum class JsonType {
    Null,
    Object,
    Array,
    String,
    Number,
    Boolean
};

class Json {
public:
    JsonType type;

    Vector<MyString> keys;
    Vector<Json> values;

    Vector<Json> elements;

    MyString str_val;
    double num_val;
    bool bool_val;

    Json();
    Json(const MyString& s);
    Json(const char* s);

    Json(int v);
    Json(long v);
    Json(long long v);
    Json(double v);

    Json& operator=(int v);
    Json& operator=(long v);
    Json& operator=(long long v);
    Json& operator=(double v);

    Json& operator=(const MyString& s);
    Json& operator=(const char* s);
    Json& operator=(const MyWString& w);

    Json& operator[](const MyString& key);
    Json& operator[](const char* key);

    const Json& operator[](const MyString& key) const;
    const Json& operator[](const char* key) const;

    bool contains(const MyString& key) const;
    bool contains(const char* key) const;

    MyString  value(const MyString& key, const MyString& def = MyString("")) const;
    MyString  value(const char* key, const char* def = "") const;

    bool      value(const char* key, bool      def) const;
    long long value(const char* key, long long def) const;

    bool is_object() const;
    bool is_array() const;

    MyString dump() const;

    static Json parse(const MyString& text);
};

#endif