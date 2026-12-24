<p align="center">
  <img src="docs/assets/ermak-pentest-logo.png" width="360" alt="ЕРМАК PENTEST — цифровая тайга">
</p>

<h1 align="center">🪓 ЕРМАК AI</h1>
<p align="center"><b>ИБ-агент на MiniMax Code CLI · цифровая тайга</b></p>

**ЕРМАК AI** — ИБ-агент для Linux: мастер-инструкция, мозг-граф Obsidian, **22 MCP-сервера**,
установщик одной командой. Только авторизованные работы.

| | |
|---|---|
| 🖥 Рантайм | **MiniMax Code CLI** (`mcode`) |
| 🧠 Мозг | Obsidian-граф: 600+ заметок, 2 300+ связей, хаб личности |
| 🔌 Инструменты | 22 MCP-сервера: разведка, OSINT, реверс, hashcat, браузер, память |

---

## 🤖 Адаптация под модели MiniMax

| Что | Как устроено |
|---|---|
| Рантайм агента | **MiniMax Code CLI** (`mcode`, пакет `@minimax-ai/code`) — установщик ставит свежую версию |
| Модели | **MiniMax-M3.1-Flash** по умолчанию; доступны MiniMax-M3 / M4 / DeepSeek-Flash |
| API | Anthropic-совместимый: `https://api.minimax.io/anthropic`, провайдер `minimax_api` |
| Пентест-агент | `cyberstrike-pent-agent` — Claude Agent SDK поверх MiniMax: разбор уязвимости и диагностика цели |
| Ключ | один на инстанс: `mcode provider set-minimax-key`; у пентест-агента — локально в `data/secrets/minimax.key` (600) |

---

## 📦 Что внутри

| Папка | Что это |
|---|---|
| [`AGENTS.md`](AGENTS.md) | мастер-инструкция: персона, ритуал старта сессии, память, границы, формат отчётов |
| [`ermak-brain/`](ermak-brain/) | мозг-шаблон (Obsidian-vault): карта графа, служебные файлы, шаблоны отчётов |
| [`.mcp.json`](.mcp.json) | 22 MCP-сервера: разведка, OSINT, реверс, hashcat, браузер, память, вулт-массло |
| [`mcp-servers/`](mcp-servers/) | реализации MCP-серверов (python + node) |
| [`tools/`](tools/) | инструменты вне MCP: api-recon, revshell |
| [`bin/`](bin/) | лаунчер, проба MCP, санитайзер, синк графа мозга, сводка на старт |
| [`apt/`](apt/) | apt-канал: ключ, sources.list, пул `.deb` и установщик |
| [`docs/`](docs/) | архитектура, карта MCP-серверов, инструкции |
| [`install.sh`](install.sh) | развёртывание: MiniMax Code CLI, node-зависимости, venv'ы MCP |

---

## ⚡ Установка

### Вариант 1 — apt-канал (рекомендуемый)

```bash
export TOKEN=<PAT с доступом к репозиторию>
curl -fsSL -H "Authorization: Bearer $TOKEN" \
  https://raw.githubusercontent.com/kodeslav/ermak-ai/main/apt/install.sh \
  | bash -s -- --token "$TOKEN"
```

Репозиторий закрытый: установщик и ключ тянутся **с токеном** — анонимная загрузка не проходит.

Установщик проверяет машину, ставит ключ репозитория в `/usr/share/keyrings/`, добавляет
`sources.list.d`, ставит пакет `ermak-ai` и **офлайн** собирает venv'ы MCP из wheelhouse.
Подробности — в [`apt/README.md`](apt/README.md).

### Вариант 2 — из репозитория

```bash
gh auth setup-git
git clone https://github.com/kodeslav/ermak-ai.git
cd ermak-ai
bash install.sh
```

Флаги: `--skip-cli` (MiniMax Code CLI уже стоит) · `--skip-mcp` · `--with-heavy`
(тяжёлый hexstrike-ai: angr, mitmproxy, z3 — сотни мегабайт) · `--live-probe` (живая проба серверов).

---

## 🔌 MCP-серверы

22 сервера: 13 на node, 8 на python-venv, 1 через npx. Полная карта с типами, ключами и
узкими местами — в [`docs/Карта MCP-серверов.md`](<docs/Карта MCP-серверов.md>).

| Группа | Серверы |
|---|---|
| 🧠 память и рассуждение | `obsidian-vault`, `ermak-brain`, `memory`, `sequential-thinking`, `filesystem` |
| 🌐 разведка и OSINT | `api-recon`, `recon-mcp`, `maigret`, `MoonMcp`, `cyberstrike-search`, `OpenOSINT` |
| 🛡 анализ и пентест | `pentest-mcp`, `hexstrike-ai`, `cyberstrike-pent-agent`, `waf-mcp`, `hashcat-mcp`, `virustotal` |
| 🔁 эксплуатация | `cyberstrike-reverse-shell` |
| 🛠 вспомогательные | `playwright`, `github`, `context7`, `magic`, `fal-ai`, `vzlom_mcp` |

Ключи пишутся **после клона** в `.mcp.json` вместо `FILL_ME` — и не коммитятся.

---

## 🔍 Проверка контура

```bash
bash bin/mcp-health.sh              # рантайм, .mcp.json, venv'ы, зависимости
python3 bin/mcp_probe.py --live     # живая проба: initialize + tools/list каждого сервера
python3 bin/sanitize.py --check     # поиск случайно попавших секретов и личных марок
```

---

## 🧠 Память (мозг)

```bash
python3 bin/brain-boot.py            # сводка на старт сессии -> ermak-brain/_meta/boot.md
python3 bin/brain-sync.py            # пересобрать граф: индексы папок и хаб «ЕРМАК AI.md»
python3 bin/brain-sync.py --check    # проверить без записи
```

Мозг — Obsidian-vault: у каждой папки свой `_index.md`, граф строится от корневого `index.md`,
хаб личности — `ЕРМАК AI.md`. Личный мозг (боевые заметки, разведданные) в репозиторий **не едет**:
здесь только шаблон структуры.

---


## 🔐 Безопасность

- **Не коммить секреты.** `bin/sanitize.py --check` — перед пушем; `.gitignore` закрывает
  `.env`, `secrets/`, `*.key`, venv'ы и node_modules.
- Ключи в `.mcp.json` — `FILL_ME` → свой ключ, файл остаётся локальным.
- Личный мозг и боевые разведданные в репозиторий не едут.
- Инструменты — для авторизованных работ. Ответственность на операторе.

Полный список — в [`SECURITY.md`](SECURITY.md) и [`LICENSE.md`](LICENSE.md).

---

## 🔑 Доступ

Материалы репозитория и обновления выдаёт владелец — по приглашению и ключу доступа.
Анонимный клон закрытых материалов не проходит.

## 📋 Требования

- Linux (Kali Linux / Ubuntu 22.04+), x86_64 или arm64;
- `python3 >= 3.10`, `node >= 18`, `npm`, `git`, `curl`, `jq`;
- ~2 ГБ на venv'ы и node_modules (с `--with-heavy` — больше).

---

<p align="center"><img src="docs/assets/ermak-pentest-logo.png" width="140" alt=""></p>
<p align="center"><sub>🪓 <b>ЕРМАК AI</b> · PENTEST · ЦИФРОВАЯ ТАЙГА · «Сказал — сделал. Матерюсь, но слово держу»</sub></p>
