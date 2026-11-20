import base64, zlib, marshal, sys, os

INPUT_FILE = "test12.py"

if not os.path.exists(INPUT_FILE):
    print(f"[-] Файл {INPUT_FILE} не найден")
    sys.exit(1)

with open(INPUT_FILE, "r", encoding="utf-8") as f:
    source = f.read()

code_obj   = compile(source, "<loader>", "exec")
marshaled  = marshal.dumps(code_obj)
compressed = zlib.compress(marshaled, 9)
b64        = base64.b64encode(compressed).decode()

q = chr(39)
oneliner = (
    f"exec(__import__({q}marshal{q}).loads("
    f"__import__({q}zlib{q}).decompress("
    f"__import__({q}base64{q}).b64decode({q}{b64}{q})"
    f")))"
)

# Проверка баланса скобок
if oneliner.count("(") != oneliner.count(")"):
    print("[-] ОШИБКА: скобки не сбалансированы!")
    sys.exit(1)

print(f"[+] Скобки сбалансированы: {oneliner.count('(')} / {oneliner.count(')')}")
print("[*] Выполняю...")
exec(oneliner)
