# C2 Web Console

React + TypeScript + Vite frontend для Go C2-сервера.

## Сборка

```bash
cd web
npm install
npm run build        # -> web/dist
```

## Запуск C2 с веб-консолью

Из каталога `server/`:

```bash
C2_API_PASSWORD='твой-пароль' go run ./cmd
```

По умолчанию веб-консоль (API + UI) работает по **HTTPS** на `127.0.0.1:8080`
и использует сертификат `server/cmd/web-cert.pem` / `web-key.pem` (если его нет —
`cert.pem` / `key.pem`). Статика берётся из `../web/dist` (или из `C2_WEB_DIR`).

Переменные окружения:

| Переменная | Назначение | По умолчанию |
|---|---|---|
| `C2_API_ADDR` | адрес веб-сервера | `127.0.0.1:8080` (`off` — отключить) |
| `C2_API_TLS` | TLS-режим: `on` (требовать HTTPS), `off` (HTTP), `auto` | `auto` (HTTPS, если найден сертификат) |
| `C2_API_TLS_CERT` | путь к PEM-сертификату | `web-cert.pem` или `cert.pem` |
| `C2_API_TLS_KEY` | путь к PEM-ключу | `web-key.pem` или `key.pem` |
| `C2_API_USER` | логин оператора | `admin` |
| `C2_API_PASSWORD` / `C2_PASSWORD` | пароль оператора | `admin` (с warning) |
| `C2_WEB_DIR` | каталог со статикой | `web/dist` (ищет от репозитория) |

Открыть: `https://127.0.0.1:8080/`.

Сертификат самоподписанный (SAN: `localhost`, `127.0.0.1`, `192.168.0.104`),
поэтому браузер покажет предупреждение — его нужно принять один раз.
Для продакшена используй сертификат от доверенного CA или reverse proxy.
Принудительный HTTP для отладки: `C2_API_TLS=off`.

## Dev-режим

Запусти C2 на `https://127.0.0.1:8080`, затем:

```bash
cd web
npm run dev
# http://127.0.0.1:5173 — /api (включая WebSocket) проксируется на https://127.0.0.1:8080
```

Vite-прокси по умолчанию ходит на `https://127.0.0.1:8080` с `secure: false`
(самоподписанный сертификат). Другой target можно задать через
`VITE_API_TARGET=http://127.0.0.1:8080 npm run dev`.

## Разделы

- **Агенты** — список, online/offline по `last_seen`, задачи: shell start/read/stop/exec,
  shellcode-файл, stage URL, exit; просмотр результатов.
- **Результаты** — вывод по выбранному агенту.
- **Листенеры** — создание, start/stop/delete, статус.
- **Stage** — загрузка payload/cover, сборка JPEG, просмотр, deploy `stage_url` агенту.
- **Build** — сборка `agent.exe` + `agent.dll` и стейджера `bghelper.exe`
  под host/port.
- **Global tasks** — добавление/просмотр/очистка глобальных задач.

## API

Все `/api/*`, кроме `/api/health` и `/api/login`, требуют cookie-сессию
(`POST /api/login`), также поддерживается `Authorization: Bearer <session-token>`.
WebSocket: `/api/ws` (события `new_agent`, `result`).

Основные endpoints:

```
POST   /api/login                {username, password}
POST   /api/logout
GET    /api/me
GET    /api/agents
GET    /api/agents/{id}
GET    /api/agents/{id}/results
POST   /api/agents/{id}/task     {type, command?, file?, url?}
GET    /api/listeners
POST   /api/listeners
POST   /api/listeners/{id}/start
POST   /api/listeners/{id}/stop
DELETE /api/listeners/{id}
GET    /api/stage
POST   /api/stage/payload        multipart file
POST   /api/stage/cover          multipart file
POST   /api/stage/build
POST   /api/stage/deploy         {agent_id, url?}
GET    /api/stage/shellcode-list
GET    /api/stage/file?name=payload|cover|output
POST   /api/build/agent          {host, port}
POST   /api/build/stager         {host, port, secure?, path?, target?, out?}
GET    /api/build/stager/file?name=bghelper.exe
POST   /api/build/dropper        {mode, host, port, payload, shellcode?}
GET    /api/global
POST   /api/global               {raw} | {payload}
DELETE /api/global
```

## Безопасность

- По умолчанию API слушает только `127.0.0.1`. Не открывай его наружу без reverse proxy с HTTPS.
- Обязательно задай `C2_API_PASSWORD` (и при необходимости `C2_API_USER`).
- Сессия — HttpOnly + Secure cookie (по HTTPS), живёт 12 часов.
- Менеджер листенеров и build-команды доступны только после логина.
