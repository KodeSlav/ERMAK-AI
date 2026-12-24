# 🗺 Карта MCP-серверов

22 сервера в `.mcp.json`. Тип: **node** — запускается через `node`, **python** — через
собственный venv в `mcp-servers/<имя>/venv`, **npx** — пакет подтягивается на лету.
Ключи смотри в столбце «ключ» — в `.mcp.json` это `FILL_ME`, вписывается **после клона**.

| # | Сервер | Тип | Что делает | Ключ |
|---|---|---|---|---|
| 1 | `obsidian-vault` | node | чтение/запись в мозг-граф Obsidian | — |
| 2 | `ermak-brain` | node | то же, но только на `ermak-brain/` | — |
| 3 | `memory` | node | долговременная память MCP (key-value) | — |
| 4 | `sequential-thinking` | node | пошаговое рассуждение | — |
| 5 | `filesystem` | node | доступ к ФС инстанса | — |
| 6 | `playwright` | node | браузер: навигация, скриншоты, ввод, сессии | — |
| 7 | `github` | node | репозитории, PR, issues | `GITHUB_PERSONAL_ACCESS_TOKEN` |
| 8 | `context7` | node | актуальная документация библиотек | — |
| 9 | `magic` | node | подбор UI-компонентов | — |
| 10 | `fal-ai` | node | генерация изображений/видео | `FAL_KEY` |
| 11 | `pentest-mcp` | node | пентест-инструменты (веб-шаблоны, CVE) | — |
| 12 | `waf-mcp` | npx | тесты WAF-правил (`@waftester/cli`) | — |
| 13 | `vzlom_mcp` | node | дорки/пейлоады/цели/инсайты, локальный `data.json` | — |
| 14 | `MoonMcp` | python | большой комбайн: разведка, OSINT, privesc, инъекции | `MOONMCP_SHODAN_API_KEY` |
| 15 | `cyberstrike-search` | python | поиск по индексам уязвимостей | shodan/fofa/quake/zoomeye/vt |
| 16 | `cyberstrike-pent-agent` | python | пентест-агент (Claude Agent SDK поверх MiniMax) | `data/secrets/minimax.key` |
| 17 | `cyberstrike-reverse-shell` | python | reverse shell-сервер (FastMCP) | — |
| 18 | `hashcat-mcp` | python | подбор/кряк хэшей | — |
| 19 | `maigret` | python | OSINT по username: 5897 сайтов | — |
| 20 | `api-recon` | python | развед API-поверхности: карта роутов, схемы, секреты | — |
| 21 | `virustotal` | python | официальный VirusTotal MCP (VTAI): отчёты, сабмиты, IOC | `VTAI_TOKEN_FILE` |
| 22 | `hexstrike-ai` | python | тяжёлый набор (angr, mitmproxy, z3) через API на `127.0.0.1:8888` | ставится с `--with-heavy` |

## 🤖 Провайдер моделей

Агент работает через **MiniMax Code CLI** (`mcode`). Провайдер `minimax_api` —
Anthropic-совместимый (`https://api.minimax.io/anthropic`), модель по умолчанию
**MiniMax-M3.1-Flash**. Ключ ставится один на инстанс:

```bash
mcode provider set-minimax-key --api-key-env
mcode provider use api-key
mcode provider test minimax_api --json
```

Пентест-агент (`cyberstrike-pent-agent`) читает ключ отдельно — из
`mcp-servers/cyberstrike-pent-agent/data/secrets/minimax.key` (права 600, в git не лежит).

## Живая проба

```bash
python3 bin/mcp_probe.py --live          # initialize + tools/list по каждому
python3 bin/mcp_probe.py --live --only hexstrike   # только один
```

Отчёт: сколько серверов ответили и сколько инструментов у каждого.

## Узкие места

- `hexstrike-ai` тянет сотни мегабайт (angr, mitmproxy, z3) — по умолчанию выключен;
- `waf-mcp` каждый раз тянет пакет через `npx` — нужен интернет;
- `MoonMcp` и `cyberstrike-search` требуют ключей, иначе работают вполсилы;
- ключи пишутся **после клона**, в `.mcp.json` вместо `FILL_ME` — и не коммитятся.
