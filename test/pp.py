def djb2_hash(s):
    hash_val = 5381
    for char in s:
        c = ord(char)
        if 65 <= c <= 90:
            c += 32
        hash_val = ((hash_val << 5) + hash_val) + c
        hash_val &= 0xFFFFFFFF
    return hash_val

# Только те, что вызывают ошибку
targets = [
    "GetModuleHandleW",
    "GetCurrentThread",
    "VirtualProtect",
    "QueueUserAPC",
]

print("// ===== Auto-generated (djb2, lowercase) =====")
print()

for name in targets:
    hash_val = djb2_hash(name)
    macro_name = f"H_{name.upper()}"
    print(f'#define {macro_name:<40} 0x{hash_val:08X} // {name}')
