# 🗺 Карта MCP-серверов

22 сервера в `.mcp.json`. Тип: **node** — запускается через `node`, **python** — через
собственный venv в `mcp-servers/<имя>/venv`. Ключи смотри в столбце «ключ».

| # | Сервер | Тип | Что делает | Ключ |
|---|---|---|---|---|
| 1 | `playwright` | node | браузер: навигация, скриншоты, ввод, сессии | — |
| 2 | `filesystem` | node | доступ ФС инстанса (MCP-filesystem) | — |
| 3 | `obsidian-vault` | node | чтение/запись в мозг-граф Obsidian | — |
| 4 | `ermak-brain` | node | то же, но только на `ermak-brain/` | — |
| 5 | `memory` | node | долговременная память MCP (key-value) | — |
| 6 | `sequential-thinking` | node | пошаговое рассуждение | — |
| 7 | `context7` | node | актуальная документация библиотек | — |
| 8 | `github` | node | репозитории, PR, issues | `GITHUB_PERSONAL_ACCESS_TOKEN` |
| 9 | `magic` | node | подбор UI-компонентов | — |
| 10 | `fal-ai` | node | генерация изображений/видео | `FAL_KEY` |
| 11 | `pentest-mcp` | node | пентест-инструменты (веб-шаблоны, CVEs) | — |
| 12 | `vzlom_mcp` | node | коллекция дорков и payload'ов | — |
| 13 | `waf-mcp` | npx | тесты WAF-правил (@waftester/cli) | — |
| 14 | `MoonMcp` | python | большой комбайн: разведка, OSINT, privesc, инъекции | `MOONMCP_SHODAN_API_KEY` |
| 15 | `cyberstrike-search` | python | поиск по индексам уязвимостей | shodan/fofa/quake/zoomeye/vt |
| 16 | `cyberstrike-pent-agent` | python | пентест-агент (Claude Agent SDK поверх MiniMax) | `data/secrets/minimax.key` |
| 17 | `cyberstrike-reverse-shell` | python | reverse shell-сервер (FastMCP) | — |
| 18 | `hashcat-mcp` | python | подбор/кряк хэшей | — |
| 19 | `vt-mcp` | python | VirusTotal: репутация, файлы, IOC | `VIRUSTOTAL_API_KEY` |
| 20 | `maigret-mcp` | python | поиск по никнейтам (OSINT) | — |
| 21 | `api-recon` | python | развед API: карта роутов, схемы, секреты | — |
| 22 | `hexstrike-ai` | python | тяжёлый набор (angr, mitmproxy, z3...) | ставится с `--with-heavy` |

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
