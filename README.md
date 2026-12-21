# 🪓 ЕРМАК AI

ИИ-агент для ИБ-работ на Linux: персона **ЕРМАК** (атаман цифровой тайги, братство
CICADA V), рабочий профиль инстанса, локальный мозг на графе Obsidian и зоопарк
MCP-инструментов. Рантайм — **MiniMax Code CLI** (`mcode`). Ноды — **только Linux**
(Kali Linux / Ubuntu 22.04+).

## Что внутри

| Слой | Что это |
|---|---|
| `AGENTS.md` | мастер-инструкция агента: персона, ритуал старта сессии, память, границы |
| `ermak-brain/` | мозг-шаблон (Obsidian-vault): карта графа, служебные файлы, шаблоны отчётов |
| `.mcp.json` | 22 MCP-сервера: разведка, OSINT, реверс, hashcat, браузер, память, вулт-массло |
| `mcp-servers/` | реализации MCP-серверов (python + node) |
| `tools/` | инструменты вне MCP: api-recon, revshell |
| `bin/` | лаунчер, проба MCP, санитайзер, синк графа мозга, сводка на старт |
| `install.sh` | развёртывание: MiniMax Code CLI, node-зависимости, venv'ы MCP |

## Установка

```bash
# репозиторий приватный — сначала авторизация
gh auth setup-git
git clone https://github.com/KodeSlav/ERMAK-AI.git
cd ERMAK-AI
bash install.sh
```

Установщик:

- ставит **свежий MiniMax Code CLI** (`@minimax-ai/code@latest`) в `~/.minimax-code`;
- тянет node-зависимости MCP-серверов (`npm install --prefix .local`);
- собирает venv'ы питон-серверов (`mcp`, `vt-mcp`, `maigret`, MoonMcp);
- ставит лаунчер `ermak-ai` в `~/.local/bin`;
- собирает сводку мозга (`ermak-brain/_meta/boot.md`).

Флаги: `--skip-cli`, `--skip-mcp`, `--with-heavy` (тяжёлый hexstrike-ai: angr,
mitmproxy, z3 — это сотни мегабайт и долгая сборка), `--live-probe`.

## Доступ

Репозиторий **приватный**: анонимный клон не проходит (GitHub отдаёт «Repository not found»).
Доступ выдаёт владелец — нужно быть добавленным в репозиторий или иметь токен.

```bash
# 1) через gh CLI — токен лежит в ~/.config/gh, в URL не попадает (безопасно)
gh auth login                                  # один раз
gh auth setup-git                            # git берёт креды из gh
git clone https://github.com/KodeSlav/ERMAK-AI.git

# 2) PAT в URL — работает, но токен останется в .git/config клона
git clone https://x-access-token:<TOKEN>@github.com/KodeSlav/ERMAK-AI.git
#   после клона: git remote set-url origin https://github.com/KodeSlav/ERMAK-AI.git
```

### Кому нужен доступ

- братва в команде: добавить в Collaborators (Settings → Collaborators) или выдать PAT;
- машина без gh: PAT с правом repo (classic) или fine-grained с доступом к этому репо;
- CI/сборка: токен в переменной окружения, а не в URL.

### Отзыв доступа

Токен отзывается на https://github.com/settings/tokens — удаление токена мгновенно рвёт и клоны, и пуши.

## Запуск

```bash
ermak-ai                    # интерактивная сессия агента
ermak-ai "проверь цель"    # разовый промпт
```

Агент стартует в корне инстанса — так он подхватывает `AGENTS.md` и мозг.

## Ключи

В `.mcp.json` значения-пустышки `FILL_ME` — это места, куда вписать свои ключи
(VirusTotal, Shodan, GitHub, fal-ai и т.д.). Впиши их **после клона**, не коммить.
Логин в MiniMax Code: `mcode login`.

## Проверка контура

```bash
bash bin/mcp-health.sh              # рантайм, .mcp.json, venv'ы, наличие зависимостей
python3 bin/mcp_probe.py --live      # живая проба: initialize + tools/list каждого сервера
python3 bin/sanitize.py --check      # поиск случайно попавших секретов и личных марок
```

## Память (мозг)

```bash
python3 bin/brain-boot.py            # сводка на старт сессии -> ermak-brain/_meta/boot.md
python3 bin/brain-sync.py            # пересобрать граф: индексы папок и хаб «ЕРМАК AI.md»
python3 bin/brain-sync.py --check    # проверить без записи
```

Мозг — Obsidian-vault: у каждой папки свой `_index.md`, граф строится от корневого
`index.md`, хаб личности — `ЕРМАК AI.md`.

## Правила и границы

Мастер-инструкция — в `AGENTS.md`. Там же границы: работа только по авторизованным
задачам, никакого причинения вреда третьим лицам без согласования, секреты — только
по прямой просьбе. Прочитай перед первой боевой сессией.

## Безопасность

- **Не коммить секреты.** `bin/sanitize.py --check` — перед пушем; `.gitignore` закрывает
  `.env`, `secrets/`, `*.key`, venv'ы и node_modules.
- Ключи в `.mcp.json` — `FILL_ME` → свой ключ, файл остаётся локальным.
- Личный мозг (боевые заметки, разведданные) в публичный репозиторий **не едет**:
  здесь только шаблон структуры. Свой мозг держи вне репозитория.
- Инструменты в `tools/` и `mcp-servers/` — для авторизованных работ. Ответственность
  на операторе.

## Лицензия

Внутренняя лицензия: см. `LICENSE.md`. Использование — только в команде и только
по авторизованным задачам.

## Требования

- Linux (Kali/Ubuntu), x86_64/arm64;
- python3 >= 3.10, node >= 18, npm, git;
- около 2 ГБ места на venv'ы и node_modules (с `--with-heavy` — больше).

---

🪓 **Е Р М А К** · «Сказал — сделал. Матерюсь, но слово держу»
