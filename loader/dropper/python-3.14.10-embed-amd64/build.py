import base64, zlib, marshal, sys, os

INPUT_FILE  = "test12.py"
OUTPUT_FILE = "oneliner.txt"

if not os.path.exists(INPUT_FILE):
    print(f"[-] Файл {INPUT_FILE} не найден")
    sys.exit(1)

with open(INPUT_FILE, "r", encoding="utf-8") as f:
    source = f.read()

code_obj   = compile(source, "<loader>", "exec")
marshaled  = marshal.dumps(code_obj)
compressed = zlib.compress(marshaled, 9)
b64        = base64.b64encode(compressed).decode()

q = chr(39)  # одинарная кавычка

# Собираем строку по частям, чтобы не запутаться в скобках
part1 = f"exec(__import__({q}marshal{q}).loads("
part2 = f"__import__({q}zlib{q}).decompress("
part3 = f"__import__({q}base64{q}).b64decode({q}{b64}{q})"
part4 = ")))"  # закрывает: b64decode, decompress, loads... стоп

# Правильно: b64decode( ... ) уже закрыт в part3.
# Осталось закрыть: decompress, loads, exec = 3 скобки.
oneliner = part1 + part2 + part3 + ")))"

# Проверка: считаем скобки
open_count  = oneliner.count("(")
close_count = oneliner.count(")")
print(f"[+] Открывающих скобок: {open_count}")
print(f"[+] Закрывающих скобок: {close_count}")
if open_count != close_count:
    print("[-] ОШИБКА: скобки не сбалансированы!")
    sys.exit(1)

with open(OUTPUT_FILE, "w", encoding="utf-8") as f:
    f.write(oneliner)

print(f"[+] Сохранено в {OUTPUT_FILE}")
print(f"[+] Длина: {len(oneliner)} символов")
print(f"[+] Последние 30 символов: ...{oneliner[-30:]}")
