#!/usr/bin/env bash
set -euo pipefail

HERE="$(cd "$(dirname "$0")" && pwd)"
ROOT="$(cd "$HERE/../.." && pwd)"

IMG="${IMG:-c2-builder}"
XWIN_VER=0.10.0
XWIN_URL="https://github.com/Jake-Shadle/xwin/releases/download/${XWIN_VER}/xwin-${XWIN_VER}-x86_64-unknown-linux-musl.tar.gz"

if [ ! -d "$HERE/xwin-${XWIN_VER}-x86_64-unknown-linux-musl" ]; then
    echo "[*] downloading xwin ${XWIN_VER}"
    curl -sL "$XWIN_URL" -o "$HERE/xwin.tar.gz"
    tar -C "$HERE" -xzf "$HERE/xwin.tar.gz"
    rm -f "$HERE/xwin.tar.gz"
fi

echo "[*] building image $IMG"
docker build -t "$IMG" "$HERE"

echo "[*] building agent (dll + exe)"
docker run --rm -v "$ROOT/beacon:/work" "$IMG" bash -c '
    python3 build_linux.py --target dll --name agent
    python3 build_linux.py --target exe --name agent
    ls -la builds/agents/agent.dll builds/agents/agent.exe
'

echo "[+] done: beacon/builds/agents/"
