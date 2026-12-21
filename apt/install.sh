#!/usr/bin/env bash
# 🪓 install.sh — установка ЕРМАК AI на новую машину Kali Linux.
#
#   curl -fsSL https://<repo>/install.sh | bash -s -- --token <GITHUB_PAT>
#
# Вариант А: fine-grained PAT (read-only на репозиторий). Токен нужен, потому
# что репозиторий приватный и патчи хранятся в приватном GitHub.
#
# Что происходит:
#   1. проверяем машину (ОС, python, node, место, права root)
#   2. ставим ключ репозитория в /usr/share/keyrings/
#   3. добавляем sources.list.d и обновляем apt
#   4. apt install ermak-ai  → postinst собирает venv ОФЛАЙН из wheelhouse
#   5. проверка: ermak-doctor

set -uo pipefail

REPO_BASE="${ERMAK_REPO_BASE:-https://github.com/kodeslav/ermak-ai/raw/main}"
TOKEN=""
YES=0

log()  { printf '\033[0;36m[ermak]\033[0m %s\n' "$*"; }
err()  { printf '\033[0;31m[ermak] ошибка:\033[0m %s\n' "$*" >&2; }
die()  { err "$*"; exit 1; }

while [ $# -gt 0 ]; do
  case "$1" in
    --token) TOKEN="${2:-}"; shift 2 ;;
    --token=*) TOKEN="${1#*=}"; shift ;;
    --repo) REPO_BASE="${2:-}"; shift 2 ;;
    --repo=*) REPO_BASE="${1#*=}"; shift ;;
    -y|--yes) YES=1; shift ;;
    -h|--help)
      sed -n '2,14p' "$0" | sed 's/^# \{0,1\}//'
      exit 0 ;;
    *) die "неизвестный аргумент: $1" ;;
  esac
done

echo
log "ЕРМАК AI — установка"
echo

# ── 1. проверка машины ──
log "проверяю машину..."

if [ ! -r /etc/os-release ]; then
  die "не читается /etc/os-release"
fi
. /etc/os-release
echo "    ОС:        ${PRETTY_NAME:-неизвестно}"

case "${ID:-}" in
  kali|debian|ubuntu) ;;
  *) log "⚠ не Kali/Debian/Ubuntu — установка может не подойти" ;;
esac

command -v python3 >/dev/null 2>&1 || die "нет python3 (apt install python3 python3-venv)"
echo "    python3:   $(python3 -V 2>&1)"
command -v node >/dev/null 2>&1 || die "нет nodejs (apt install nodejs npm)"
echo "    node:      $(node -v 2>&1)"
command -v apt-get >/dev/null 2>&1 || die "нет apt-get"

AVAIL=$(df -Pk / | awk 'NR==2{print $4}')
echo "    место:     $((AVAIL / 1024 / 1024)) ГБ свободно"
[ "$AVAIL" -lt 3145728 ] && log "⚠ нужно ~3 ГБ, маловато места"

if [ "$(id -u)" -ne 0 ]; then
  log "нужны права root — перезапускаю через sudo"
  if command -v sudo >/dev/null 2>&1; then
    exec sudo -E bash "$0" "${ERMAK_ARGS:-}" 2>/dev/null || {
      log "sudo с аргументами не сработал, пробую с токеном напрямую"
      sudo -E bash "$0" --token "$TOKEN"
    }
  else
    die "нет sudo — запусти от root"
  fi
fi
echo

# ── 2. токен ──
if [ -z "$TOKEN" ]; then
  echo "Требуется GitHub fine-grained PAT (read-only на репозиторий ЕРМАК AI)."
  echo "Вставь токен (ввод не отображается):"
  read -r -s TOKEN
  echo
fi
[ -z "$TOKEN" ] && die "токен не задан"
echo "    токен: получен"

# ── 3. ключ репозитория ──
log "ставлю ключ репозитория..."
KEYRING=/usr/share/keyrings/ermak-ai.gpg
if curl -fsSL -H "Authorization: Bearer $TOKEN" \
     "$REPO_BASE/apt/ermak-ai.gpg" -o "$KEYRING" 2>/dev/null; then
  echo "    ключ: скачан"
elif curl -fsSL "$REPO_BASE/apt/ermak-ai.gpg" -o "$KEYRING" 2>/dev/null; then
  echo "    ключ: скачан (без токена)"
else
  die "не удалось скачать ключ репозитория с $REPO_BASE/apt/ermak-ai.gpg"
fi
chmod 644 "$KEYRING"

# ── 4. sources.list.d ──
log "подключаю репозиторий..."
cat > /etc/apt/sources.list.d/ermak-ai.list <<EOF
deb [signed-by=$KEYRING] $REPO_BASE/apt stable main
EOF
echo "    $(cat /etc/apt/sources.list.d/ermak-ai.list)"

# токен для apt (если репо приватный и отдаётся через raw.githubusercontent)
mkdir -p /etc/apt/auth.conf.d
cat > /etc/apt/auth.conf.d/ermak-ai.conf <<EOF
machine raw.githubusercontent.com
  login ermak
  password $TOKEN
EOF
chmod 600 /etc/apt/auth.conf.d/ermak-ai.conf

log "обновляю индекс apt..."
apt-get update -qq 2>&1 | grep -viE '^(Get|Hit|Ign)' | head -5

# ── 5. установка ──
log "ставлю пакет ermak-ai (venv собираются офлайн, это займёт минуту)..."
DEBIAN_FRONTEND=noninteractive apt-get install -y ermak-ai 2>&1 | tail -12

# ── 6. проверка ──
echo
log "проверяю установку..."
ermak-doctor 2>&1 | head -30

echo
log "готово"
echo
echo "  Запустить агента:   ermak"
echo "  Диагностика:        ermak-doctor"
echo "  Свой личный мозг:  ermak brain pull <репозиторий>"
echo "  Удалить:            sudo apt remove ermak-ai"
echo
