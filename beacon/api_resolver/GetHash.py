def djb2_hash(s):
    """Хеширование строки алгоритмом djb2 (с приведением к нижнему регистру)"""
    hash_val = 5381
    for char in s:
        c = ord(char)
        # Приводим к нижнему регистру (A-Z -> a-z)
        if 65 <= c <= 90:
            c += 32
        hash_val = ((hash_val << 5) + hash_val) + c
        hash_val &= 0xFFFFFFFF # Оставляем только 32 бита
    return hash_val

# Список всех строк, которые используются в проекте
targets = {
    "DLL": [
        "kernel32.dll",
        "winhttp.dll",
        "bcrypt.dll",
        "crypt32.dll",
        "ntdll.dll",
        "user32.dll",
        "advapi32.dll"
    ],
    "KERNEL32": [
        "LoadLibraryW",
        "LoadLibraryA",
        "GetProcAddress",
        "CreateThread",
        "WaitForSingleObject",
        "CloseHandle",
        "OpenProcess",
        "GetExitCodeThread",
        "VirtualFree",
        "CreateToolhelp32Snapshot",
        "Process32FirstW",
        "Process32NextW",
        "CreateProcessW",
        "TerminateProcess",
        "ResumeThread",
        "GetComputerNameW",
        "ExitThread",
        "GetUserNameW",
        "GetCurrentProcess",
        "WaitForDebugEvent",
        "ContinueDebugEvent",
        "DebugActiveProcessStop",
        "CreateTimerQueue",
        "CreateTimerQueueTimer",
        "CreateEventW",
        "SetEvent"
    ],
    "USER32" : [
	"EnumDisplaySettings",
	"EnumDisplaySettingsA"
    ],
    "WINHTTP": [
        "WinHttpOpen",
        "WinHttpConnect",
        "WinHttpOpenRequest",
        "WinHttpSendRequest",
        "WinHttpReceiveResponse",
        "WinHttpReadData",
        "WinHttpCloseHandle",
        "WinHttpSetOption"
    ],
    "CRYPT32": [
        "CryptBinaryToStringA",
        "CryptStringToBinaryA"
    ],
    "BCRYPT": [
        "BCryptOpenAlgorithmProvider",
        "BCryptCloseAlgorithmProvider",
        "BCryptSetProperty",
        "BCryptGenerateSymmetricKey",
        "BCryptDestroyKey",
        "BCryptDecrypt"
    ],
    "ADVAPI32": [
        "OpenProcessToken",
        "GetTokenInformation"
    ],
    "NTDLL": [
        "NtAllocateVirtualMemory",
        "RtlGetVersion",
        "NtWriteVirtualMemory",
        "NtProtectVirtualMemory",
        "NtCreateThreadEx",
        "NtQueueApcThread",
        "NtClose",
        "NtDelayExecution",
	"EtwEventWrite"
    ],
    "OTHER": [
        "ReflectiveLoader"
    ]
}

print("// ============================================")
print("// Хеши сгенерированы через djb2")
print("// Скопируй этот блок в api_resolver/resolver.h")
print("// ============================================\n")

for category, names in targets.items():
    print(f"// --- {category} ---")
    for name in names:
        hash_val = djb2_hash(name)
        # Форматируем имя макроса: заменяем точки на подчеркивания, все в верхний регистр
        macro_name = f"H_{name.replace('.', '_').upper()}"
        print(f'#define {macro_name:<40} 0x{hash_val:08X} // {name}')
    print()
