def djb2_hash(s):
    h = 5381
    for c in s:
        c = ord(c)
        if 65 <= c <= 90: c += 32
        h = ((h << 5) + h) + c
        h &= 0xFFFFFFFF
    return h

for name in ["cryptbase.dll", "CreateTimerQueueTimer", "SetEvent", "CreateEventW", "CreateTimerQueue", "RtlCaptureContext"]:
    macro = f"H_{name.replace('.', '_').upper()}"
    print(f'#define {macro:<40} 0x{djb2_hash(name):08X} // {name}')
