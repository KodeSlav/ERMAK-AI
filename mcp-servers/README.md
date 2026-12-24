# 🔌 MCP-серверы

Реализации MCP-серверов: **наш код** и **вендоренный сторонний**. Подключаются все 22
из `.mcp.json` — карта с типами и ключами в [`../docs/Карта MCP-серверов.md`](<../docs/Карта MCP-серверов.md>).

## 🛠 Наш код

| Каталог | Что это | Python | Ключ |
|---|---|---|---|
| `cyberstrike-pent-agent/` | пентест-агент: Claude Agent SDK поверх MiniMax — разбор уязвимости и диагностика цели | 3.14 | `data/secrets/minimax.key` (600) |
| `cyberstrike-search/` | поиск по индексам уязвимостей: shodan, fofa, quake, zoomeye, vt | 3.14 | индексы |
| `cyberstrike-reverse-shell/` | reverse shell-сервер на FastMCP | 3.14 | — |
| `hashcat-mcp/` | подбор и кряк хэшей | 3.13 | — |
| `maigret-mcp/` | OSINT по username: 5897 сайтов (обёртка над CLI maigret) | 3.14 | — |
| `MoonMcp/` | комбайн: разведка, OSINT, privesc, инъекции | 3.14 | `MOONMCP_SHODAN_API_KEY` |
| `vt-mcp/` | официальный VirusTotal MCP (VTAI): отчёты, сабмиты, IOC | 3.13 | `VTAI_TOKEN_FILE` |
| `hexstrike-ai/` | тяжёлый набор (angr, mitmproxy, z3) через API на `127.0.0.1:8888` | 3.13 | ставится с `--with-heavy` |

Каталог `api-recon` лежит в [`../tools/`](../tools/) — он тоже подключается как MCP.

## 📦 Вендоренный сторонний код

Собран без правок, лицензия — в каталоге каждого проекта. **Не правим руками**:
обновляем целиком при апдейте.

`MCP-Kali-Server` · `OpenOSINT` · `Pentest-MCP-Server` · `agent101-mcp` · `cicada-cam` ·
`cve-mcp-server` · `doctrine-mcp` · `eyesharvester-mcp` · `kb-mcp` · `leakix-mcp` ·
`mcp-recon` · `mcpwner` · `mergen-mcp` · `mikrotik-mcp` · `offsec-mcp` · `omega-mcp` ·
`osint-mcp` · `proxy-mcp` · `recon-mcp` · `shannon-mcp` · `webhook-mcp` · `xsstarget`

## ⚙️ Окружение

- `venv/` **не в git** (`.gitignore`: `**/venv/`) — ставится офлайн из wheelhouse
  (`dist/install-mcp-offline.sh` после установки пакета) или через `install.sh`.
- `requirements.lock` в каждом каталоге — с хэшами: установка идёт с `--require-hashes`.
- Ключи — в `.mcp.json` (значения `FILL_ME`), в git не едут.
