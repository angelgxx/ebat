import sys
import os

XOR_KEY = b"Sup3rS3cr3tK3y_2024!@#$%^&*()"


def xor_crypt(data: bytes, key: bytes) -> bytes:
    key_len = len(key)
    return bytes(data[i] ^ key[i % key_len] for i in range(len(data)))


def main():
    if len(sys.argv) != 3:
        print(f"Usage: python {os.path.basename(sys.argv[0])} <input> <output>")
        sys.exit(1)

    in_path, out_path = sys.argv[1], sys.argv[2]

    with open(in_path, "rb") as f:
        data = f.read()

    print(f"[*] Прочитано {len(data)} байт из {in_path}")

    encrypted = xor_crypt(data, XOR_KEY)

    with open(out_path, "wb") as f:
        f.write(encrypted)

    print(f"[+] Зашифровано и сохранено в {out_path} ({len(encrypted)} байт)")


if __name__ == "__main__":
    main()
