import ctypes
import sys

# Windows Constants
MEM_COMMIT = 0x1000
MEM_RESERVE = 0x2000
PAGE_EXECUTE_READWRITE = 0x40

IMAGE_DOS_SIGNATURE = 0x5A4D
IMAGE_NT_SIGNATURE = 0x00004550
IMAGE_REL_BASED_DIR64 = 10

DLL_PROCESS_ATTACH = 1

kernel32 = ctypes.windll.kernel32

kernel32.VirtualAlloc.restype = ctypes.c_void_p
kernel32.VirtualAlloc.argtypes = [ctypes.c_void_p, ctypes.c_size_t, ctypes.c_ulong, ctypes.c_ulong]

kernel32.VirtualProtect.restype = ctypes.c_bool
kernel32.VirtualProtect.argtypes = [ctypes.c_void_p, ctypes.c_size_t, ctypes.c_ulong, ctypes.POINTER(ctypes.c_ulong)]

kernel32.CreateThread.restype = ctypes.c_void_p
kernel32.CreateThread.argtypes = [ctypes.c_void_p, ctypes.c_size_t, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_ulong, ctypes.POINTER(ctypes.c_ulong)]

kernel32.LoadLibraryA.restype = ctypes.c_void_p
kernel32.LoadLibraryA.argtypes = [ctypes.c_char_p]

kernel32.GetProcAddress.restype = ctypes.c_void_p
kernel32.GetProcAddress.argtypes = [ctypes.c_void_p, ctypes.c_char_p]

def map_pe(payload_data):
    if not payload_data or len(payload_data) < 64:
        print("[-] Invalid payload size.")
        return False

    # 1. Проверка заголовков
    if int.from_bytes(payload_data[0:2], 'little') != IMAGE_DOS_SIGNATURE:
        print("[-] Invalid DOS signature")
        return False

    e_lfanew = int.from_bytes(payload_data[60:64], 'little')
    if int.from_bytes(payload_data[e_lfanew:e_lfanew+4], 'little') != IMAGE_NT_SIGNATURE:
        print("[-] Invalid NT signature")
        return False

    opt_header_offset = e_lfanew + 24
    size_of_image = int.from_bytes(payload_data[opt_header_offset+56 : opt_header_offset+60], 'little')
    image_base = int.from_bytes(payload_data[opt_header_offset+24 : opt_header_offset+32], 'little')
    size_of_headers = int.from_bytes(payload_data[opt_header_offset+60 : opt_header_offset+64], 'little')
    address_of_entry_point = int.from_bytes(payload_data[opt_header_offset+16 : opt_header_offset+20], 'little')
    number_of_sections = int.from_bytes(payload_data[e_lfanew+6 : e_lfanew+8], 'little')

    # 2. Выделение памяти под весь образ (пока RWX для удобства настройки)
    base_address = kernel32.VirtualAlloc(None, size_of_image, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE)
    if not base_address:
        print("[-] VirtualAlloc failed")
        return False
    print(f"[+] Allocated image base at: 0x{base_address:X}")

    # Копирование заголовков
    payload_buf = (ctypes.c_char * len(payload_data)).from_buffer_copy(payload_data)
    payload_ptr = ctypes.addressof(payload_buf)
    ctypes.memmove(base_address, payload_ptr, size_of_headers)

    # 3. Маппинг секций
    section_header_offset = opt_header_offset + 240
    section_size = 40
    sections_info = []

    for i in range(number_of_sections):
        sec_offset = section_header_offset + (i * section_size)
        virtual_address = int.from_bytes(payload_data[sec_offset+12 : sec_offset+16], 'little')
        size_of_raw_data = int.from_bytes(payload_data[sec_offset+16 : sec_offset+20], 'little')
        pointer_to_raw_data = int.from_bytes(payload_data[sec_offset+20 : sec_offset+24], 'little')
        characteristics = int.from_bytes(payload_data[sec_offset+36 : sec_offset+40], 'little')
        sec_name = payload_data[sec_offset : sec_offset+8].split(b'\x00')[0].decode('utf-8', errors='ignore')

        if size_of_raw_data > 0:
            dest = base_address + virtual_address
            src = payload_ptr + pointer_to_raw_data
            ctypes.memmove(dest, src, size_of_raw_data)
            print(f"[+] Mapped section {sec_name} at RVA: 0x{virtual_address:X}")

        sections_info.append({
            'dest': base_address + virtual_address,
            'size': size_of_raw_data,
            'characteristics': characteristics
        })

    # 4. Применение релокаций
    delta = base_address - image_base
    if delta != 0:
        reloc_dir_offset = opt_header_offset + 112 + (5 * 8)
        reloc_dir_rva = int.from_bytes(payload_data[reloc_dir_offset : reloc_dir_offset + 4], 'little')
        reloc_dir_size = int.from_bytes(payload_data[reloc_dir_offset + 4 : reloc_dir_offset + 8], 'little')

        if reloc_dir_size > 0:
            current_reloc = base_address + reloc_dir_rva
            while True:
                block_rva = ctypes.c_uint32.from_address(current_reloc).value
                block_size = ctypes.c_uint32.from_address(current_reloc + 4).value
                if block_rva == 0 or block_size == 0:
                    break

                count = (block_size - 8) // 2
                info_ptr = current_reloc + 8

                for i in range(count):
                    info_val = ctypes.c_uint16.from_address(info_ptr + (i * 2)).value
                    if (info_val >> 12) == IMAGE_REL_BASED_DIR64:
                        target_ptr = base_address + block_rva + (info_val & 0x0FFF)
                        val = ctypes.c_uint64.from_address(target_ptr).value
                        ctypes.c_uint64.from_address(target_ptr).value = val + delta

                current_reloc += block_size
            print("[+] Relocations applied successfully.")

    # 5. Разрешение импорта (IAT)
    import_dir_offset = opt_header_offset + 112 + (1 * 8)
    import_dir_rva = int.from_bytes(payload_data[import_dir_offset : import_dir_offset + 4], 'little')

    if import_dir_rva > 0:
        import_desc = base_address + import_dir_rva
        while True:
            original_first_thunk = ctypes.c_uint32.from_address(import_desc).value
            name_rva = ctypes.c_uint32.from_address(import_desc + 12).value
            first_thunk = ctypes.c_uint32.from_address(import_desc + 16).value

            if name_rva == 0:
                break

            dll_name_ptr = base_address + name_rva
            dll_name = ctypes.c_char_p(dll_name_ptr).value
            
            h_dll = kernel32.LoadLibraryA(dll_name)
            if not h_dll:
                print(f"[-] Failed to load dependency DLL")
                return False

            thunk_rva = original_first_thunk if original_first_thunk != 0 else first_thunk
            int_thunk = base_address + thunk_rva
            iat_thunk = base_address + first_thunk

            while True:
                thunk_val = ctypes.c_uint64.from_address(int_thunk).value
                if thunk_val == 0:
                    break

                if thunk_val & 0x8000000000000000:
                    ordinal = thunk_val & 0xFFFF
                    func = kernel32.GetProcAddress(h_dll, ctypes.c_void_p(ordinal))
                else:
                    func_name_ptr = base_address + thunk_val + 2
                    func_name = ctypes.c_char_p(func_name_ptr).value
                    func = kernel32.GetProcAddress(h_dll, func_name)

                if not func:
                    print("[-] Failed to resolve import function")
                    return False

                ctypes.c_uint64.from_address(iat_thunk).value = func
                int_thunk += 8
                iat_thunk += 8

            import_desc += 20
        print("[+] IAT resolved successfully.")

    # 6. Обработка и выполнение TLS-колбэков (критично для инициализации CRT/компилятора)
    # Индекс TLS Directory в Data Directory массива — 9
    tls_dir_offset = opt_header_offset + 112 + (9 * 8)
    tls_dir_rva = int.from_bytes(payload_data[tls_dir_offset : tls_dir_offset + 4], 'little')
    tls_dir_size = int.from_bytes(payload_data[tls_dir_offset + 4 : tls_dir_offset + 8], 'little')

    if tls_dir_rva > 0 and tls_dir_size > 0:
        print("[*] Processing TLS callbacks...")
        # Структура IMAGE_TLS_DIRECTORY64: AddressOfCallbacks находится на смещении 24 (в 64-битном бинарнике)
        tls_struct_ptr = base_address + tls_dir_rva
        # AddressOfCallbacks (ULONGLONG) лежит по смещению +24 от начала структуры TLS
        callbacks_va = ctypes.c_uint64.from_address(tls_struct_ptr + 24).value
        
        if callbacks_va != 0:
            # Массив указателей на функции обратного вызова, завершающийся нулем
            current_callback_ptr = callbacks_va # В x64 это может быть абсолютный VA или RVA в зависимости от линкера, но чаще VA после релокаций
            while True:
                callback_func_addr = ctypes.c_uint64.from_address(current_callback_ptr).value
                if callback_func_addr == 0:
                    break
                
                print(f"[+] Executing TLS callback at: 0x{callback_func_addr:X}")
                # Сигнатура TLS callback: void NTAPI Callback(PVOID DllHandle, DWORD Reason, PVOID Reserved)
                tls_func = ctypes.CFUNCTYPE(None, ctypes.c_void_p, ctypes.c_ulong, ctypes.c_void_p)(callback_func_addr)
                try:
                    tls_func(base_address, DLL_PROCESS_ATTACH, None)
                except Exception as e:
                    print(f"[-] TLS callback exception: {e}")
                
                current_callback_ptr += 8

    # 7. Восстановление реальных прав защиты секций (MemoryProtection)
    for sec in sections_info:
        if sec['size'] > 0:
            characteristics = sec['characteristics']
            is_exec = bool(characteristics & 0x20000000)
            is_write = bool(characteristics & 0x80000000)
            is_read = bool(characteristics & 0x40000000)
            
            prot = 0x02 # PAGE_READONLY
            if is_exec and is_write: prot = 0x40 # PAGE_EXECUTE_READWRITE
            elif is_exec and is_read: prot = 0x20 # PAGE_EXECUTE_READ
            elif is_read and is_write: prot = 0x04 # PAGE_READWRITE
            elif is_read: prot = 0x02 # PAGE_READONLY

            old_prot = ctypes.c_ulong()
            kernel32.VirtualProtect(ctypes.c_void_p(sec['dest']), sec['size'], prot, ctypes.byref(old_prot))

    print("[*] Section memory protections applied.")

    # 8. Запуск точки входа
    entry_point = base_address + address_of_entry_point
    print(f"[+] Launching entry point at: 0x{entry_point:X}\n--------------------------")

    h_thread = kernel32.CreateThread(None, 0, ctypes.c_void_p(entry_point), None, 0, None)
    if h_thread:
        kernel32.WaitForSingleObject(h_thread, 0xFFFFFFFF)
        
        exit_code = ctypes.c_ulong()
        kernel32.GetExitCodeThread(h_thread, ctypes.byref(exit_code))
        print(f"\n--------------------------\n[+] Execution finished. Exit Code: 0x{exit_code.value:X}")

        kernel32.CloseHandle(h_thread)
        return True

    print("[-] CreateThread failed")
    return False

if __name__ == "__main__":
    if len(sys.argv) < 2:
        print("Usage: python mapper.py <bghelper.exe or target.dll>")
        sys.exit(1)

    with open(sys.argv[1], "rb") as f:
        map_pe(f.read())
