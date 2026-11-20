#include "Mystring.h"

static usize my_strlen(const char* s) {
    usize n = 0;
    while (s[n]) n++;
    return n;
}

static void my_memcpy_str(char* d, const char* s, usize n) {
    for (usize i = 0; i < n; ++i) d[i] = s[i];
}

void MyString::copyFrom(const char* str, usize length) {
    capacity_ = length + 1;
    data_ = static_cast<char*>(my_malloc(capacity_));
    my_memcpy_str(data_, str, length);
    data_[length] = '\0';
    size_ = length;
}

MyString::MyString() : data_(nullptr), size_(0), capacity_(0) {}

MyString::MyString(const char* str) {
    if (str) {
        usize len = my_strlen(str);
        copyFrom(str, len);
    } else {
        data_ = nullptr;
        size_ = 0;
        capacity_ = 0;
    }
}

MyString::MyString(const char* str, usize length) {
    if (str && length > 0) {
        copyFrom(str, length);
    } else {
        data_ = nullptr;
        size_ = 0;
        capacity_ = 0;
    }
}

MyString::MyString(const MyString& other)
    : data_(nullptr), size_(0), capacity_(0) {
    if (other.data_) {
        copyFrom(other.data_, other.size_);
    }
}

MyString::MyString(MyString&& other)
    : data_(other.data_), size_(other.size_), capacity_(other.capacity_) {
    other.data_ = nullptr;
    other.size_ = 0;
    other.capacity_ = 0;
}

MyString::~MyString() {
    if (data_) my_free(data_);
}

MyString& MyString::operator=(const MyString& other) {
    if (this != &other) {
        MyString tmp(other);
        char* td = data_; data_ = tmp.data_; tmp.data_ = td;
        usize ts = size_; size_ = tmp.size_; tmp.size_ = ts;
        usize tc = capacity_; capacity_ = tmp.capacity_; tmp.capacity_ = tc;
    }
    return *this;
}

MyString& MyString::operator=(MyString&& other) {
    if (this != &other) {
        if (data_) my_free(data_);
        data_ = other.data_;
        size_ = other.size_;
        capacity_ = other.capacity_;
        other.data_ = nullptr;
        other.size_ = 0;
        other.capacity_ = 0;
    }
    return *this;
}

usize MyString::size() const { return size_; }
usize MyString::capacity() const { return capacity_; }
bool MyString::empty() const { return size_ == 0; }
const char* MyString::c_str() const { return data_ ? data_ : ""; }

char& MyString::operator[](usize index) { return data_[index]; }
const char& MyString::operator[](usize index) const { return data_[index]; }

void MyString::clear() {
    if (data_) my_free(data_);
    data_ = nullptr;
    size_ = 0;
    capacity_ = 0;
}

void MyString::append(const char* str) {
    if (!str) return;
    append(str, my_strlen(str));
}

void MyString::append(const MyString& str) {
    append(str.c_str(), str.size());
}

void MyString::append(const char* str, usize len) {
    if (!str || len == 0) return;

    usize new_size = size_ + len;

    // хватает ли capacity (нужен +1 под '\0')
    if (new_size + 1 > capacity_) {
        usize new_cap = capacity_ == 0 ? (new_size + 1) : capacity_;
        while (new_cap < new_size + 1) new_cap *= 2;

        char* new_data = static_cast<char*>(my_malloc(new_cap));
        if (!new_data) return;   // аллокация не удалась — выходим

        if (data_) {
            my_memcpy_str(new_data, data_, size_);
            my_free(data_);
        }
        data_ = new_data;
        capacity_ = new_cap;
    }

    my_memcpy_str(data_ + size_, str, len);
    size_ = new_size;
    data_[size_] = '\0';
}

bool operator==(const MyString& a, const MyString& b) {
    if (a.size_ != b.size_) return false;
    for (usize i = 0; i < a.size_; ++i) {
        if (a.data_[i] != b.data_[i]) return false;
    }
    return true;
}

bool operator!=(const MyString& a, const MyString& b) {
    return !(a == b);
}