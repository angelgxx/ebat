import marshal

# Читаем байткод напрямую из файла
with open("payload.bin", "rb") as f:
    payload_bytes = f.read()

# Десериализуем и запускаем
code_obj = marshal.loads(payload_bytes)
exec(code_obj)
