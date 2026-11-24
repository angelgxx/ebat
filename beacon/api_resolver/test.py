def djb2_hash(s):
    hash_val = 5381
    for char in s:
        c = ord(char)
        if 65 <= c <= 90: # Приводим к нижнему регистру (A-Z -> a-z)
            c += 32
        hash_val = ((hash_val << 5) + hash_val) + c
        hash_val &= 0xFFFFFFFF
    return hash_val

names = [
    "WaitForDebugEvent",
    "ContinueDebugEvent",
    "DebugActiveProcessStop"
]

for name in names:
    print(f'#define H_{name.upper():<35} 0x{djb2_hash(name):08X} // {name}')
