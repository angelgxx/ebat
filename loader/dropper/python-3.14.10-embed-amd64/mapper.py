import ctypes
import os
import sys

MEM_COMMIT = 0x1000
MEM_RESERVE = 0x2000
PAGE_EXECUTE_READWRITE = 0x40

IMAGE_DOS_SIGNATURE = 0x5A4D
IMAGE_NT_SIGNATURE = 0x00004550
IMAGE_FILE_MACHINE_AMD64 = 0x8664
IMAGE_REL_BASED_DIR64 = 10

kernel32 = ctypes.windll.kernel32

kernel32.VirtualAlloc.restype = ctypes.c_void_p
kernel32.VirtualAlloc.argtypes = [ctypes.c_void_p, ctypes.c_size_t, ctypes.c_ulong, ctypes.c_ulong]

kernel32.CreateThread.restype = ctypes.c_void_p
kernel32.CreateThread.argtypes = [ctypes.c_void_p, ctypes.c_size_t, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_ulong, ctypes.POINTER(ctypes.c_ulong)]

kernel32.LoadLibraryA.restype = ctypes.c_void_p
kernel32.LoadLibraryA.argtypes = [ctypes.c_char_p]

kernel32.GetProcAddress.restype = ctypes.c_void_p
kernel32.GetProcAddress.argtypes = [ctypes.c_void_p, ctypes.c_char_p]

kernel32.GetExitCodeThread.argtypes = [ctypes.c_void_p, ctypes.POINTER(ctypes.c_ulong)]

# Структуры для Vectored Exception Handler
class EXCEPTION_RECORD(ctypes.Structure):
    _fields_ = [
        ("ExceptionCode", ctypes.c_ulong),
        ("ExceptionFlags", ctypes.c_ulong),
        ("ExceptionRecord", ctypes.c_void_p),
        ("ExceptionAddress", ctypes.c_void_p),
        ("NumberParameters", ctypes.c_ulong),
        ("ExceptionInformation", ctypes.c_void_p * 15)
    ]

class M128A(ctypes.Structure):
    _fields_ = [("Low", ctypes.c_ulonglong), ("High", ctypes.c_longlong)]

class XSAVE_FORMAT(ctypes.Structure):
    _fields_ = [
        ("ControlWord", ctypes.c_ushort), ("StatusWord", ctypes.c_ushort),
        ("TagWord", ctypes.c_ubyte), ("Reserved1", ctypes.c_ubyte),
        ("ErrorOpcode", ctypes.c_ushort), ("ErrorOffset", ctypes.c_ulong),
        ("ErrorSelector", ctypes.c_ushort), ("Reserved2", ctypes.c_ushort),
        ("DataOffset", ctypes.c_ulong), ("DataSelector", ctypes.c_ushort),
        ("Reserved3", ctypes.c_ushort), ("MxCsr", ctypes.c_ulong), ("MxCsr_Mask", ctypes.c_ulong),
        ("FloatRegisters", M128A * 8), ("XmmRegisters", M128A * 16),
        ("Reserved4", ctypes.c_ubyte * 96)
    ]

class CONTEXT(ctypes.Structure):
    _fields_ = [
        ("P1Home", ctypes.c_ulonglong), ("P2Home", ctypes.c_ulonglong), ("P3Home", ctypes.c_ulonglong),
        ("P4Home", ctypes.c_ulonglong), ("P5Home", ctypes.c_ulonglong), ("P6Home", ctypes.c_ulonglong),
        ("ContextFlags", ctypes.c_ulong), ("MxCsr", ctypes.c_ulong),
        ("SegCs", ctypes.c_ushort), ("SegDs", ctypes.c_ushort), ("SegEs", ctypes.c_ushort),
        ("SegFs", ctypes.c_ushort), ("SegGs", ctypes.c_ushort), ("SegSs", ctypes.c_ulong),
        ("EFlags", ctypes.c_ulong),
        ("Dr0", ctypes.c_ulonglong), ("Dr1", ctypes.c_ulonglong), ("Dr2", ctypes.c_ulonglong),
        ("Dr3", ctypes.c_ulonglong), ("Dr6", ctypes.c_ulonglong), ("Dr7", ctypes.c_ulonglong),
        ("Rax", ctypes.c_ulonglong), ("Rcx", ctypes.c_ulonglong), ("Rdx", ctypes.c_ulonglong),
        ("Rbx", ctypes.c_ulonglong), ("Rsp", ctypes.c_ulonglong), ("Rbp", ctypes.c_ulonglong),
        ("Rsi", ctypes.c_ulonglong), ("Rdi", ctypes.c_ulonglong), ("R8", ctypes.c_ulonglong),
        ("R9", ctypes.c_ulonglong), ("R10", ctypes.c_ulonglong), ("R11", ctypes.c_ulonglong),
        ("R12", ctypes.c_ulonglong), ("R13", ctypes.c_ulonglong), ("R14", ctypes.c_ulonglong),
        ("R15", ctypes.c_ulonglong), ("Rip", ctypes.c_ulonglong),
        ("FltSave", XSAVE_FORMAT),
        ("VectorRegister", M128A * 26), ("VectorControl", ctypes.c_ulonglong)
    ]

class EXCEPTION_POINTERS(ctypes.Structure):
    _fields_ = [("ExceptionRecord", ctypes.POINTER(EXCEPTION_RECORD)), ("ContextRecord", ctypes.POINTER(CONTEXT))]

# Callback для перехвата крахов
@ctypes.CFUNCTYPE(ctypes.c_long, ctypes.POINTER(EXCEPTION_POINTERS))
def exception_handler(ep):
    rec = ep.contents.ExceptionRecord.contents
    ctx = ep.contents.ContextRecord.contents
    code = rec.ExceptionCode
    addr = rec.ExceptionAddress
    
    code_names = {
        0xC0000005: "STATUS_ACCESS_VIOLATION",
        0xC00000FD: "STATUS_STACK_OVERFLOW",
        0xC0000374: "STATUS_HEAP_CORRUPTION",
        0xC0000409: "STATUS_STACK_BUFFER_OVERRUN"
    }
    name = code_names.get(code, f"UNKNOWN (0x{code:08X})")
    
    print(f"\n[-] CAUGHT EXCEPTION IN MAPPED CODE!")
    print(f"    [-] Exception: {name}")
    print(f"    [-] Address: {addr}")
    print(f"    [-] RIP: 0x{ctx.Rip:X}, RSP: 0x{ctx.Rsp:X}")
    print(f"    [-] RAX: 0x{ctx.Rax:X}, RBX: 0x{ctx.Rbx:X}, RCX: 0x{ctx.Rcx:X}, RDX: 0x{ctx.Rdx:X}")
    return 0 # EXCEPTION_CONTINUE_SEARCH

def map_locally(payload_data):
    if not payload_data or len(payload_data) < 64:
        print("[-] Invalid payload size.")
        return False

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

    base_address = kernel32.VirtualAlloc(None, size_of_image, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE)
    if not base_address:
        print("[-] VirtualAlloc failed")
        return False
    print(f"[+] Allocated at: 0x{base_address:X}")

    payload_buf = (ctypes.c_char * len(payload_data)).from_buffer_copy(payload_data)
    payload_ptr = ctypes.addressof(payload_buf)

    ctypes.memmove(base_address, payload_ptr, size_of_headers)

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

    # Релокации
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
            print("[+] Relocations applied.")

    # Разрешение импорта (IAT)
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
                print(f"[-] Failed to load DLL dependency")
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

    # Права защиты секций
    for sec in sections_info:
        if sec['size'] > 0:
            is_exec = bool(sec['characteristics'] & 0x20000000)
            is_write = bool(sec['characteristics'] & 0x80000000)
            
            prot = 0x02
            if is_exec and is_write: prot = 0x40
            elif is_exec: prot = 0x20
            elif is_write: prot = 0x04

            old_prot = ctypes.c_ulong()
            kernel32.VirtualProtect(ctypes.c_void_p(sec['dest']), sec['size'], prot, ctypes.byref(old_prot))

    # Регистрируем обработчик ошибок перед запуском потока
    kernel32.AddVectoredExceptionHandler(1, exception_handler)

    # Запуск точки входа
    entry_point = base_address + address_of_entry_point
    print(f"[+] Launching thread at: 0x{entry_point:X}\n--------------------------")

    h_thread = kernel32.CreateThread(None, 0, ctypes.c_void_p(entry_point), None, 0, None)
    if h_thread:
        kernel32.WaitForSingleObject(h_thread, 0xFFFFFFFF)
        
        exit_code = ctypes.c_ulong()
        kernel32.GetExitCodeThread(h_thread, ctypes.byref(exit_code))
        print(f"\n--------------------------\n[+] Thread finished. Exit Code: 0x{exit_code.value:X}")

        kernel32.CloseHandle(h_thread)
        return True

    print("[-] CreateThread failed")
    return False

if __name__ == "__main__":
    if len(sys.argv) < 2:
        print("Usage: python mapper.py <bghelper.exe>")
        sys.exit(1)

    with open(sys.argv[1], "rb") as f:
        map_locally(f.read())
