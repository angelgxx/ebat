#ifndef MYMEMORY_H
#define MYMEMORY_H

typedef unsigned long long usize;

void* my_memcpy(void* dest, const void* src, usize n);

void* my_memmove(void* dest, const void* src, usize n);

int my_memcmp(const void* lhs, const void* rhs, usize n);

void* my_malloc(usize size);

void my_free(void* ptr);

#endif
