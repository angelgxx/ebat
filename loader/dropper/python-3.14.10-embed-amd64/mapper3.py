import sys, tempfile, subprocess

if len(sys.argv) < 2:
    print("Usage: python script.py <exe>")
    sys.exit(1)

data = open(sys.argv[1], "rb").read()

# Создаем файл с закрытым автоудалением
tmp = tempfile.NamedTemporaryFile(delete=False, suffix=".exe")
tmp_name = tmp.name
tmp.write(data)
tmp.close()  # Закрываем дескриптор, чтобы ОС освободила файл для запуска

try:
    subprocess.run([tmp_name])
except Exception as e:
    print(f"[-] Error: {e}")
