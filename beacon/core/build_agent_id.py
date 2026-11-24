#!/usr/bin/env python3
"""Генерирует UUID и вшивает в заголовочный файл как AGENT_ID."""

import sys
import re
import uuid
import os


def main():
    if len(sys.argv) < 2:
        print(f"Usage: {sys.argv[0]} <header_file>")
        sys.exit(1)

    header_path = sys.argv[1]

    if not os.path.isfile(header_path):
        print(f"[-] File not found: {header_path}")
        sys.exit(1)

    new_id = str(uuid.uuid4())
    print(f"[*] Generated agent_id: {new_id}")

    with open(header_path, 'r', encoding='utf-8') as f:
        content = f.read()

    pattern = r'(#define\s+AGENT_ID\s+)"[^"]*"'

    if not re.search(pattern, content):
        print(f"[!] Pattern not found in {header_path}")
        print(f'    Expected: #define AGENT_ID "..."')
        sys.exit(1)

    content = re.sub(pattern, rf'\g<1>"{new_id}"', content)

    with open(header_path, 'w', encoding='utf-8') as f:
        f.write(content)

    os.utime(header_path, None)

    print(f"[+] Injected into {header_path}")
    print(f"[+] Agent ID: {new_id}")


if __name__ == "__main__":
    main()
