# ⚙️ Скрипты инстанса

| Скрипт | Что делает |
|---|---|
| `ermak-ai.sh` | вход в инстанс: тянет мозг, проверяет граф, печатает баннер, стартует агента |
| `brain-boot.py` | сводка на старт сессии → `ermak-brain/_meta/boot.md` |
| `brain-sync.py` | пересборка графа мозга: индексы папок + хаб «ЕРМАК AI.md»; `--check` — без записи |
| `dir-review.py` | ревизия дерева инстанса: разбухание, мусор, секреты |
| `mark-live-session.sh` | метка живой сессии — чтобы доставка в чат ушла именно сюда |
| `mcp-health.sh` | проверка контура: рантайм, `.mcp.json`, venv'ы, зависимости |
| `mcp_probe.py` | живая проба MCP-серверов: `initialize` + `tools/list` по каждому |
| `sanitize.py` | санитайзер: ищет секреты и личные марки в дереве; `--check` / `--fix` / `--json` |

## ⚡ Обычный день

```bash
bash bin/mcp-health.sh              # контур в порядке?
python3 bin/mcp_probe.py --live     # серверы отвечают?
python3 bin/sanitize.py --check     # чисто перед пушем?
python3 bin/brain-sync.py --check   # граф мозга цел?
```

