


void junk() {
    volatile unsigned char x = 0xAA;
    for (int i = 0; i < 1000; ++i) {
        x = (x ^ i) + (i * 3);
        x ^= 0x55;
        x = (x << 1) | (x >> 7);
    }
}