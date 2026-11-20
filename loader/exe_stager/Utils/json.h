#ifndef MY_JSON_H
#define MY_JSON_H

#include <stdint.h>

#include "Mystring.h"
#include "vector.h"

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

    // --- конструкторы ---
    Json();
    Json(const MyString& s);
    Json(const char* s);

    Json(int v);
    Json(long v);
    Json(long long v);      // == int64_t на MSVC x64
    Json(double v);

    // ВНИМАНИЕ: Json(bool) НЕ объявляем — иначе "stager" уйдёт в bool через
    // указатель→bool и JSON станет {"action":true}. bool пишем только явно:
    //   Json b; b.type = JsonType::Boolean; b.bool_val = true;

    // --- присваивания ---
    Json& operator=(int v);
    Json& operator=(long v);
    Json& operator=(long long v);
    Json& operator=(double v);

    // operator=(bool) НЕ объявляем — см. выше.

    // --- доступ ---
    Json& operator[](const MyString& key);
    Json& operator[](const char* key);

    bool contains(const MyString& key) const;
    bool contains(const char* key) const;

    // --- чтение ---
    MyString  value(const MyString& key, const MyString& def = MyString("")) const;
    MyString  value(const char* key, const char* def = "") const;

    bool      value(const char* key, bool      def) const;   // чтение bool из JSON
    long long value(const char* key, long long def) const;

    // --- прочее ---
    bool is_object() const;
    bool is_array() const;

    MyString dump() const;

    static Json parse(const MyString& text);
};

#endif