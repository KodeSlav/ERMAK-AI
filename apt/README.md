# 📦 APT-канал

Собственный apt-репозиторий: установка одной командой, `.deb` собран офлайн, venv'ы MCP
ставятся из wheelhouse **без сети**.

## Что внутри

```
apt/
├── install.sh                      установщик: проверка машины → ключ → sources.list → apt install
├── ermak-ai.gpg                    ключ репозитория (импорт в /usr/share/keyrings/)
├── dists/stable/                   метаданные: Release, InRelease, Packages(.gz)
└── pool/main/e/ermak-ai/           сам пакет: ermak-ai_1.0.0_amd64.deb + parts/ + sha256
```

## ⚡ Установка

```bash
export TOKEN=<PAT с доступом к репозиторию>
curl -fsSL -H "Authorization: Bearer $TOKEN" \
  https://raw.githubusercontent.com/kodeslav/ermak-ai/main/apt/install.sh \
  | bash -s -- --token "$TOKEN"
```

Ключ репозитория нужен, потому что патчи хранятся в закрытом GitHub. Установщик:

1. проверяет ОС, `python3`, `node`, место и права root;
2. ставит `ermak-ai.gpg` в `/usr/share/keyrings/`;
3. добавляет `/etc/apt/sources.list.d/ermak-ai.list` и обновляет apt;
4. ставит пакет `ermak-ai` → `postinst` собирает venv'ы **офлайн** из wheelhouse;
5. прогоняет `ermak-doctor`.

Флаги: `--token` (обязателен) · `--repo` (другой адрес источника) · `-y` (без вопросов).

## 🔐 Ключ

```bash
curl -fsSL -H "Authorization: Bearer $TOKEN" \
  https://raw.githubusercontent.com/kodeslav/ermak-ai/main/apt/ermak-ai.gpg \
  | sudo tee /usr/share/keyrings/ermak-ai.gpg >/dev/null
```

Отпечаток ключа проверяется по `apt/dists/stable/InRelease`.

## 📥 Пакет

`ermak-ai_1.0.0_amd64.deb` (~690 МБ) — полный комплект агента: инструкция, мозг-шаблон,
22 MCP-сервера, документация. Крупный размер из-за wheelhouse с зависимостями
Python; при установке сети не нужно — пакеты уже внутри.
