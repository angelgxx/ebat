#!/usr/bin/env bash
# Runs the C2 server from server/cmd (so c2.db, cert.pem/key.pem and shellcode/
# resolve to the intended files) with a writable DB.
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
CMD_DIR="$HERE/cmd"

cd "$CMD_DIR"

# By default use server/cmd/c2.db unless C2_DB is already provided.
export C2_DB="${C2_DB:-$CMD_DIR/c2.db}"
export C2_STAGE_DIR="${C2_STAGE_DIR:-$HERE/staging}"
export C2_WEB_DIR="${C2_WEB_DIR:-$HERE/../web/dist}"
export C2_API_ADDR="${C2_API_ADDR:-127.0.0.1:8080}"

# Web console is HTTPS by default. Set C2_API_TLS=off to disable TLS explicitly.
export C2_API_TLS="${C2_API_TLS:-on}"
if [ -f "$CMD_DIR/web-cert.pem" ] && [ -f "$CMD_DIR/web-key.pem" ]; then
  export C2_API_TLS_CERT="${C2_API_TLS_CERT:-$CMD_DIR/web-cert.pem}"
  export C2_API_TLS_KEY="${C2_API_TLS_KEY:-$CMD_DIR/web-key.pem}"
else
  export C2_API_TLS_CERT="${C2_API_TLS_CERT:-$CMD_DIR/cert.pem}"
  export C2_API_TLS_KEY="${C2_API_TLS_KEY:-$CMD_DIR/key.pem}"
fi

if [ -z "${C2_API_PASSWORD:-}" ] && [ -z "${C2_PASSWORD:-}" ]; then
  echo "[!] C2_API_PASSWORD не задан — веб-консоль будет использовать пароль 'admin'." >&2
fi

exec go run . "$@"
