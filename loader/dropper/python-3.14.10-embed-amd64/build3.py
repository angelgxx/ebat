import sys, os

INPUT_FILE  = "grabber.py"
OUTPUT_FILE = "oneliner.txt"

if not os.path.exists(INPUT_FILE):
    print(f"[-] Нет файла {INPUT_FILE}")
    sys.exit(1)

with open(INPUT_FILE, "r", encoding="utf-8") as f:
    source = f.read()

# Экранируем спецсимволы
escaped = source.replace("\\", "\\\\").replace('"', '\\"').replace("\n", "\\n")

# Добавляем \n в конец, чтобы REPL сразу выполнил
oneliner = f'exec("{escaped}")\n'

with open(OUTPUT_FILE, "w", encoding="utf-8") as f:
    f.write(oneliner)

print(f"[+] Сохранено в {OUTPUT_FILE}")
print(f"[+] Длина: {len(oneliner)} символов")
