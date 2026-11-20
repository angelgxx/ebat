import ctypes
import os

# Константы WinAPI
MEM_COMMIT = 0x1000
MEM_RESERVE = 0x2000
PAGE_EXECUTE_READWRITE = 0x40

IMAGE_DOS_SIGNATURE = 0x5A4D      # 'MZ'
IMAGE_NT_SIGNATURE = 0x00004550   # 'PE\0\0'

# Типы релокаций
IMAGE_REL_BASED_HIGHLOW = 3
IMAGE_REL_BASED_DIR64 = 10

kernel32 = ctypes.windll.kernel32

# Настройка сигнатур функций WinAPI
kernel32.VirtualAlloc.restype = ctypes.c_void_p
kernel32.VirtualAlloc.argtypes = [ctypes.c_void_p, ctypes.c_size_t, ctypes.c_ulong, ctypes.c_ulong]

kernel32.RtlMoveMemory.argtypes = [ctypes.c_void_p, ctypes.c_void_p, ctypes.c_size_t]

def manual_map_pe(file_path):
    if not os.path.exists(file_path):
        raise FileNotFoundError(f"[-] File not found: {file_path}")

    with open(file_path, "rb") as f:
        file_data = bytearray(f.read())

    # 1. Проверка DOS заголовка
    e_magic = int.from_bytes(file_data[0:2], byteorder='little')
    if e_magic != IMAGE_DOS_SIGNATURE:
        raise ValueError("[-] Invalid DOS signature (not a PE file)")

    e_lfanew = int.from_bytes(file_data[60:64], byteorder='little')

    # 2. Проверка NT заголовков
    nt_signature = int.from_bytes(file_data[e_lfanew:e_lfanew+4], byteorder='little')
    if nt_signature != IMAGE_NT_SIGNATURE:
        raise ValueError("[-] Invalid NT signature")

    # Читаем основные поля Optional Header
    # Смещения внутри IMAGE_NT_HEADERS для 64-бит (PE32+):
    # OptionalHeader начинается сразу после FileHeader (e_lfanew + 4 (signature) + 20 (FileHeader)) = e_lfanew + 24
    opt_header_offset = e_lfanew + 24
    
    # Определяем разрядность (Magic: 0x10B - PE32, 0x20B - PE32+)
    magic = int.from_bytes(file_data[opt_header_offset:opt_header_offset+2], byteorder='little')
    is_64bit = (magic == 0x20B)

    # SizeOfImage
    size_of_image_offset = opt_header_offset + (56 if is_64bit else 56) # Смещение SizeOfImage в OptionalHeader одинаково
    size_of_image = int.from_bytes(file_data[opt_header_offset+56 : opt_header_offset+60], byteorder='little')
    
    # ImageBase
    image_base_offset = opt_header_offset + 24
    if is_64bit:
        original_image_base = int.from_bytes(file_data[image_base_offset : image_base_offset+8], byteorder='little')
    else:
        original_image_base = int.from_bytes(file_data[image_base_offset : image_base_offset+4], byteorder='little')

    # AddressOfEntryPoint (RVA)
    entry_point_offset = opt_header_offset + (16 if is_64bit else 16)
    address_of_entry_point = int.from_bytes(file_data[opt_header_offset+16 : opt_header_offset+20], byteorder='little')

    # NumberOfSections и SizeOfHeaders
    number_of_sections = int.from_bytes(file_data[e_lfanew+6 : e_lfanew+8], byteorder='little')
    size_of_headers = int.from_bytes(file_data[opt_header_offset+60 : opt_header_offset+64], byteorder='little')

    print(f"[*] SizeOfImage: {size_of_image} bytes")
    print(f"[*] EntryPoint RVA: 0x{address_of_entry_point:X}")

    # 3. Выделяем память под весь образ
    p_target_image = kernel32.VirtualAlloc(None, size_of_image, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE)
    if not p_target_image:
        raise ctypes.WinError(kernel32.GetLastError())

    print(f"[+] Allocated memory at: 0x{p_target_image:X}")

    # 4. Копируем заголовки PE
    ctypes.memmove(p_target_image, file_data, size_of_headers)

    # 5. Копируем секции по их VirtualAddress (RVA)
    section_header_offset = opt_header_offset + (240 if is_64bit else 224) # Размер OptionalHeader для 64/32 бит
    section_size = 40 # Размер структуры IMAGE_SECTION_HEADER

    for i in range(number_of_sections):
        sec_offset = section_header_offset + (i * section_size)
        
        # Читаем имя секции (8 байт), VirtualAddress (4 байта), SizeOfRawData (4 байта), PointerToRawData (4 байта)
        virtual_address = int.from_bytes(file_data[sec_offset+12 : sec_offset+16], byteorder='little')
        size_of_raw_data = int.from_bytes(file_data[sec_offset+16 : sec_offset+20], byteorder='little')
        pointer_to_raw_data = int.from_bytes(file_data[sec_offset+20 : sec_offset+24], byteorder='little')

        if size_of_raw_data > 0:
            dest_ptr = p_target_image + virtual_address
            src_ptr = ctypes.c_void_p(int.from_bytes(ctypes.addressof(ctypes.c_char.from_buffer_copy(file_data)) + pointer_to_raw_data, 'native') if False else (ctypes.addressof((ctypes.c_char * len(file_data)).from_buffer(file_data)) + pointer_to_raw_data))
            
            ctypes.memmove(dest_ptr, src_ptr, size_of_raw_data)

    # 6. Обработка базовых релокаций (Base Relocations)
    delta = p_target_image - original_image_base
    if delta != 0:
        # Получаем директорию релокаций из DataDirectory
        # Для 64-бит релокации идут на 6-м индексе (базовый массив DataDirectory начинается с +112 байт от OptionalHeader)
        data_dir_offset = opt_header_offset + (112 if is_64bit else 96)
        reloc_dir_rva = int.from_bytes(file_data[data_dir_offset + 48 : data_dir_offset + 52], byteorder='little')
        reloc_dir_size = int.from_bytes(file_data[data_dir_offset + 52 : data_dir_offset + 56], byteorder='little')

        if reloc_dir_rva > 0 and reloc_dir_size > 0:
            current_reloc_offset = reloc_dir_rva
            parsed_size = 0
            
            while parsed_size < reloc_dir_size:
                block_rva = int.from_bytes(file_data[p_target_image - p_target_image + current_reloc_offset : current_reloc_offset+4], byteorder='little') # упрощенный доступ через память
                # Проще читать прямо из выделенной памяти образа:
                mem_block_header = p_target_image + current_reloc_offset
                block_rva = ctypes.c_uint32.from_address(mem_block_header).value
                block_size = ctypes.c_uint32.from_address(mem_block_header + 4).value

                if block_rva == 0 or block_size == 0:
                    break

                num_entries = (block_size - 8) // 2
                entry_ptr = mem_block_header + 8

                for _ in range(num_entries):
                    entry_val = ctypes.c_uint16.from_address(entry_ptr).value
                    reloc_type = entry_val >> 12
                    offset = entry_val & 0xFFF

                    target_addr_ptr = p_target_image + block_rva + offset

                    if reloc_type == IMAGE_REL_BASED_DIR64: # 10
                        val = ctypes.c_uint64.from_address(target_addr_ptr).value
                        ctypes.c_uint64.from_address(target_addr_ptr).value = val + delta
                    elif reloc_type == IMAGE_REL_BASED_HIGHLOW: # 3
                        val = ctypes.c_uint32.from_address(target_addr_ptr).value
                        ctypes.c_uint32.from_address(target_addr_ptr).value = val + int(delta)

                    entry_ptr += 2

                current_reloc_offset += block_size
                parsed_size += block_size

    print("[+] Relocations fixed successfully.")

    # 7. Запуск точки входа (Entry Point)
    entry_point_addr = p_target_image + address_of_entry_point
    print(f"[+] Executing entry point at 0x{entry_point_addr:X}")

    # Создаем и запускаем поток на точку входа маппированного PE
    handle = kernel32.CreateThread(None, 0, ctypes.c_void_p(entry_point_addr), None, 0, None)
    if not handle:
        raise ctypes.WinError(kernel32.GetLastError())

    kernel32.WaitForSingleObject(handle, 0xFFFFFFFF)

# Укажите путь к вашему скомпилированному файлу
if __name__ == "__main__":
    manual_map_pe("payload.exe")
