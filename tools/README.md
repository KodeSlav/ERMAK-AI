# 🛠 Инструменты вне MCP

То, что агент зовёт не через MCP-сервер, а напрямую из шелла.

| Что | Файлы | Назначение |
|---|---|---|
| **api-recon** | `api-recon/SKILL.md`, `reference.md`, `mcp/server.py`, `scripts/*` | развед API-поверхности веб-приложений: статический сбор эндпоинтов из JS-бандлов, обход MPA, восстановление дерева прав. Лицензия AGPL-3.0, проект — RuoJi6/ARTEX |
| **revshell** | `revshell/revshell.py`, `handler.py`, `selftest.py` | reverse shell: приём соединения и интерактив |
| **revshell-pentest** | `revshell-pentest/*` | вариант для пентест-стенда, с self-тестом |
| **ermak-revshell** | `ermak-revshell/listener.py`, `revshell.py` | наш вариант слушателя |
| **ws-rpc** | `ws-rpc.py` | WebSocket-RPC к app-server MiniMax Code (сокет `~/.minimax/app-server-control/app-server.sock`) |

## 🚀 Быстрый старт

```bash
python3 tools/api-recon/mcp/server.py --help   # справка по разведке API
python3 tools/revshell/selftest.py              # самопроверка канала
python3 tools/ermak-revshell/listener.py --help
```

`api-recon` подключается к агенту как MCP-сервер (см. `.mcp.json`), остальное — прямой
вызов из шелла.
