#include "MyWstring.h"

static usize my_wstrlen(const wchar_t* s) {
    usize n = 0;
    while (s[n]) n++;
    return n;
}

static void my_wmemcpy(wchar_t* d, const wchar_t* s, usize n) {
    for (usize i = 0; i < n; ++i) d[i] = s[i];
}

void MyWString::copyFrom(const wchar_t* str, usize length) {
    data_ = static_cast<wchar_t*>(my_malloc((length + 1) * sizeof(wchar_t)));
    my_wmemcpy(data_, str, length);
    data_[length] = L'\0';
    size_ = length;
}

MyWString::MyWString() : data_(nullptr), size_(0) {}

MyWString::MyWString(const wchar_t* str) {
    if (str) {
        size_ = my_wstrlen(str);
        copyFrom(str, size_);
    } else {
        data_ = nullptr;
        size_ = 0;
    }
}

MyWString::MyWString(const wchar_t* str, usize length) {
    if (str && length > 0) {
        copyFrom(str, length);
    } else {
        data_ = nullptr;
        size_ = 0;
    }
}

MyWString::MyWString(const MyWString& other) : data_(nullptr), size_(0) {
    if (other.data_) {
        copyFrom(other.data_, other.size_);
    }
}

MyWString::MyWString(MyWString&& other) : data_(other.data_), size_(other.size_) {
    other.data_ = nullptr;
    other.size_ = 0;
}

MyWString::~MyWString() {
    if (data_) my_free(data_);
}

MyWString& MyWString::operator=(const MyWString& other) {
    if (this != &other) {
        MyWString tmp(other);
        wchar_t* td = data_; data_ = tmp.data_; tmp.data_ = td;
        usize ts = size_; size_ = tmp.size_; tmp.size_ = ts;
    }
    return *this;
}

MyWString& MyWString::operator=(MyWString&& other) {
    if (this != &other) {
        if (data_) my_free(data_);
        data_ = other.data_;
        size_ = other.size_;
        other.data_ = nullptr;
        other.size_ = 0;
    }
    return *this;
}

usize MyWString::size() const { return size_; }
bool MyWString::empty() const { return size_ == 0; }
const wchar_t* MyWString::c_str() const { return data_ ? data_ : L""; }

wchar_t& MyWString::operator[](usize index) { return data_[index]; }
const wchar_t& MyWString::operator[](usize index) const { return data_[index]; }

void MyWString::clear() {
    if (data_) my_free(data_);
    data_ = nullptr;
    size_ = 0;
}

void MyWString::append(const wchar_t* str) {
    if (!str) return;
    append(str, my_wstrlen(str));
}

void MyWString::append(const MyWString& str) {
    append(str.c_str(), str.size());
}

void MyWString::append(const wchar_t* str, usize len) {
    if (!str || len == 0) return;
    
    usize new_size = size_ + len;
    wchar_t* new_data = static_cast<wchar_t*>(my_malloc((new_size + 1) * sizeof(wchar_t)));
    
    if (data_) {
        my_wmemcpy(new_data, data_, size_);
        my_free(data_);
    }
    
    my_wmemcpy(new_data + size_, str, len);
    new_data[new_size] = L'\0';
    
    data_ = new_data;
    size_ = new_size;
}

bool operator==(const MyWString& a, const MyWString& b) {
    if (a.size_ != b.size_) return false;
    for (usize i = 0; i < a.size_; ++i) {
        if (a.data_[i] != b.data_[i]) return false;
    }
    return true;
}

bool operator!=(const MyWString& a, const MyWString& b) {
    return !(a == b);
}