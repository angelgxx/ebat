#ifndef VECTOR_H
#define VECTOR_H

#include "mymemory.h"

typedef unsigned long long usize;

inline void* operator new(usize, void* ptr) noexcept { return ptr; }
inline void operator delete(void*, void*) noexcept {}

template <typename T>
class Vector {
private:
    T* data_;
    usize size_;
    usize capacity_;

    void grow(usize new_capacity) {
        T* new_data = static_cast<T*>(my_malloc(new_capacity * sizeof(T)));
        for (usize i = 0; i < size_; ++i) {
            new (&new_data[i]) T(data_[i]);
            data_[i].~T();
        }
        my_free(data_);
        data_ = new_data;
        capacity_ = new_capacity;
    }

    void destroy_all() {
        for (usize i = 0; i < size_; ++i) data_[i].~T();
        my_free(data_);
    }

public:
    Vector() : data_(nullptr), size_(0), capacity_(0) {}

    explicit Vector(usize count)
        : data_(count ? static_cast<T*>(my_malloc(count * sizeof(T))) : nullptr),
          size_(count), capacity_(count) {
        for (usize i = 0; i < count; ++i) new (&data_[i]) T();
    }

    Vector(const Vector& other)
        : data_(other.size_ ? static_cast<T*>(my_malloc(other.size_ * sizeof(T))) : nullptr),
          size_(other.size_), capacity_(other.size_) {
        for (usize i = 0; i < size_; ++i) new (&data_[i]) T(other.data_[i]);
    }

    Vector(Vector&& other)
        : data_(other.data_), size_(other.size_), capacity_(other.capacity_) {
        other.data_ = nullptr;
        other.size_ = other.capacity_ = 0;
    }

    Vector& operator=(const Vector& other) {
        if (this != &other) {
            Vector tmp(other);
            swap(tmp);
        }
        return *this;
    }

    Vector& operator=(Vector&& other) {
        if (this != &other) {
            destroy_all();
            data_ = other.data_;
            size_ = other.size_;
            capacity_ = other.capacity_;
            other.data_ = nullptr;
            other.size_ = other.capacity_ = 0;
        }
        return *this;
    }

    ~Vector() { destroy_all(); }

    void swap(Vector& other) {
        T* td = data_; data_ = other.data_; other.data_ = td;
        usize ts = size_; size_ = other.size_; other.size_ = ts;
        usize tc = capacity_; capacity_ = other.capacity_; other.capacity_ = tc;
    }

    T& operator[](usize i) { return data_[i]; }
    const T& operator[](usize i) const { return data_[i]; }

    usize size() const { return size_; }
    usize capacity() const { return capacity_; }
    bool empty() const { return size_ == 0; }

    T* data() { return data_; }
    const T* data() const { return data_; }

    T* begin() { return data_; }
    T* end() { return data_ + size_; }
    const T* begin() const { return data_; }
    const T* end() const { return data_ + size_; }

    void push_back(const T& value) {
        if (size_ == capacity_) grow(capacity_ == 0 ? 1 : capacity_ * 2);
        new (&data_[size_]) T(value);
        ++size_;
    }

    void push_back(T&& value) {
        if (size_ == capacity_) grow(capacity_ == 0 ? 1 : capacity_ * 2);
        new (&data_[size_]) T(value);
        ++size_;
    }

    void pop_back() {
        --size_;
        data_[size_].~T();
    }

    void clear() {
        for (usize i = 0; i < size_; ++i) data_[i].~T();
        size_ = 0;
    }
};

#endif