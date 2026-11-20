oimport ctypes

# 1. Читаем байты напрямую из .exe файла
with open("bghelper.exe", "rb") as f:
    exe_bytes = f.read()

kernel32 = ctypes.windll.kernel32

# Указываем ctypes возвращаемые типы как указатели
kernel32.VirtualAlloc.restype = ctypes.c_void_p
kernel32.CreateThread.restype = ctypes.c_void_p

# 2. Выделяем память (PAGE_EXECUTE_READWRITE = 0x40, MEM_COMMIT|MEM_RESERVE = 0x3000)
ptr = kernel32.VirtualAlloc(
    None, 
    len(exe_bytes), 
    0x3000, 
    0x40
)

if not ptr:
    raise ctypes.WinError()

# Создаем буфер по адресу выделенной памяти
buffer = (ctypes.c_char * len(exe_bytes)).from_address(ptr)

# 3. Копируем байты .exe в выделенную память
buffer.raw = exe_bytes

# 4. Запускаем поток в текущем процессе
handle = kernel32.CreateThread(
    None, 
    0, 
    ctypes.c_void_p(ptr), 
    None, 
    0, 
    None
)

if not handle:
    raise ctypes.WinError()

# 5. Ожидаем завершения потока
kernel32.WaitForSingleObject(handle, 0xFFFFFFFF)
