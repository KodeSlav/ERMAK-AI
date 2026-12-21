#!/usr/bin/env bash
# 🪓 install.sh — развёртывание инстанса ЕРМАК AI (MiniMax Code CLI, Linux).
#
#   bash install.sh                 # полная установка
#   bash install.sh --skip-mcp      # только CLI и node-зависимости
#   bash install.sh --skip-cli      # без MiniMax Code CLI (уже стоит)
#   bash install.sh --with-heavy    # плюс тяжёлый hexstrike-ai (angr, mitmproxy, z3)
#   bash install.sh --live-probe    # живая проба MCP-серверов (initialize + tools/list)
#
# Что делает:
#   1. проверяет рантайм (python3, node, npm) и место на диске;
#   2. ставит свежую версию MiniMax Code CLI (@minimax-ai/code@latest);
#   3. ставит node-зависимости MCP-серверов (.local/package.json, vzlom_mcp);
#   4. собирает venv'ы питон-серверов MCP;
#   5. проверяет .mcp.json, ставит лаунчер и печатает, что заполнить руками.

set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$ROOT"

SKIP_CLI=0
SKIP_MCP=0
WITH_HEAVY=0
LIVE_PROBE=0

log()  { printf '\033[0;36m[ermak]\033[0m %s\n' "$*"; }
warn() { printf '\033[0;33m[ermak]\033[0m %s\n' "$*" >&2; }
die()  { printf '\033[0;31m[ermak] ошибка:\033[0m %s\n' "$*" >&2; exit 1; }

while [ $# -gt 0 ]; do
  case "$1" in
    --skip-cli)   SKIP_CLI=1; shift ;;
    --skip-mcp)   SKIP_MCP=1; shift ;;
    --with-heavy) WITH_HEAVY=1; shift ;;
    --live-probe) LIVE_PROBE=1; shift ;;
    -h|--help)    grep '^#' "$0" | grep -v '^#!' | cut -c3- ; exit 0 ;;
    *)            die "неизвестный аргумент: $1" ;;
  esac
done

# ── 1. рантайм ────────────────────────────────────────────────────────────
log "проверяю рантайм"
[ "$(uname -s)" = "Linux" ] || die "инстанс собран под Linux — эта машина $(uname -s)"
command -v python3 >/dev/null 2>&1 || die "нужен python3"
python3 -c 'import sys; raise SystemExit(0 if sys.version_info >= (3, 10) else 1)' || die "нужен python3 >= 3.10"
command -v node >/dev/null 2>&1 || die "нужен node >= 18"
NODE_MAJOR="$(node -p 'process.versions.node.split(".")[0]')"
[ "$NODE_MAJOR" -ge 18 ] || die "нужен node >= 18"
command -v npm >/dev/null 2>&1 || die "нужен npm"
FREE_MB="$(df -Pm . | awk 'NR==2{print $4}')"
[ "${FREE_MB:-0}" -ge 2048 ] || warn "мало места (${FREE_MB} МБ) — тяжёлые серверы могут не встать"
log "python3 $(python3 -V 2>&1 | cut -d' ' -f2) · node $(node -v) · npm $(npm -v)"

# ── 2. MiniMax Code CLI ───────────────────────────────────────────────────
MCODE_PREFIX="$HOME/.minimax-code"
if [ "$SKIP_CLI" -eq 1 ]; then
  log "MiniMax Code CLI: пропущен (--skip-cli)"
else
  log "ставлю свежий MiniMax Code CLI (@minimax-ai/code@latest) в $MCODE_PREFIX"
  mkdir -p "$MCODE_PREFIX"
  if npm install -g --prefix "$MCODE_PREFIX" @minimax-ai/code@latest; then
    log "MiniMax Code CLI: $(ls "$MCODE_PREFIX"/bin 2>/dev/null | tr '\n' ' ')"
  else
    warn "CLI не встал — проверь сеть до registry.npmjs.org"
  fi
  # npm 11+ блокирует install-скрипты: без них нативный модуль рантайма
  # (better-sqlite3) не собирается, и агент не стартует ("Could not locate the bindings file").
  CLI_PKG_DIR="$MCODE_PREFIX/lib/node_modules/@minimax-ai/code"
  if [ -d "$CLI_PKG_DIR" ] && npm install-scripts --help >/dev/null 2>&1; then
    log "разрешаю install-скрипты npm (нативные модули)"
    ( cd "$CLI_PKG_DIR" && npm install-scripts approve --all >/dev/null 2>&1 && npm rebuild better-sqlite3 >/dev/null 2>&1 ) || true
  fi
  if [ -d "$CLI_PKG_DIR" ] && ! find "$CLI_PKG_DIR" -name 'better_sqlite3.node' 2>/dev/null | grep -q .; then
    warn "нативный модуль better-sqlite3 не собран — агенту без него не стартовать."
    warn "  поставь build-essential и python3-dev, затем: cd $CLI_PKG_DIR && npm rebuild better-sqlite3"
  fi
fi
MCODE="$MCODE_PREFIX/bin/mcode"
[ -x "$MCODE" ] || MCODE="$(command -v mcode 2>/dev/null || true)"
if [ -n "${MCODE:-}" ] && [ -x "$MCODE" ]; then log "MiniMax Code: $MCODE ($("$MCODE" --version 2>/dev/null | head -1))"; else warn "MiniMax Code CLI не найден"; fi

# ── 3. node-зависимости MCP ───────────────────────────────────────────────
if [ "$SKIP_MCP" -eq 1 ]; then
  log "MCP-зависимости: пропущены (--skip-mcp)"
else
  if [ -f .local/package.json ]; then
    log "ставлю node-зависимости MCP (.local)"
    npm install --prefix .local --silent || warn "npm install .local не прошёл"
  fi
  if [ -f .config/opencode/mcp/vzlom_mcp/package.json ]; then
    log "ставлю зависимости vzlom_mcp"
    ( cd .config/opencode/mcp/vzlom_mcp && npm install --silent ) || warn "vzlom_mcp: npm install не прошёл"
  fi
fi

# ── 4. venv'ы питон-серверов ──────────────────────────────────────────────
py_venv() {
  local dir="$1"; shift
  [ -d "$dir" ] || return 0
  local abs vpy
  abs="$(cd "$dir" && pwd)"
  vpy="$abs/venv/bin/python"
  if [ -x "$vpy" ]; then log "venv есть: $dir"; return 0; fi
  log "собираю venv: $dir"
  python3 -m venv "$abs/venv" || { warn "venv $dir не собрался"; return 0; }
  "$vpy" -m pip install --quiet --upgrade pip >/dev/null 2>&1 || true
  if ! ( cd "$abs" && "$vpy" -m pip install "$@" ) >"$abs/venv/install.log" 2>&1; then
    warn "зависимости $dir не встали (хвост лога):"
    tail -3 "$abs/venv/install.log" | sed 's/^/    /' >&2
  fi
}

if [ "$SKIP_MCP" -eq 1 ]; then
  log "venv'ы: пропущены (--skip-mcp)"
else
  py_venv mcp-servers/MoonMcp -e .
  py_venv mcp-servers/cyberstrike-reverse-shell mcp
  py_venv mcp-servers/cyberstrike-search mcp
  py_venv mcp-servers/cyberstrike-pent-agent mcp
  py_venv mcp-servers/hashcat-mcp mcp
  py_venv mcp-servers/vt-mcp vt-mcp
  py_venv mcp-servers/maigret-mcp -r requirements.txt
  py_venv tools/api-recon/mcp mcp
  if [ "$WITH_HEAVY" -eq 1 ]; then
    py_venv mcp-servers/hexstrike-ai -r requirements.txt
  else
    log "hexstrike-ai пропущен (тяжёлый: angr, mitmproxy, z3) — ставь флагом --with-heavy"
  fi
fi

# ── 5. конфиг и мозг ──────────────────────────────────────────────────────
if [ -f .mcp.json ]; then
  python3 -c 'import json,sys; d=json.load(open(".mcp.json")); sys.exit(0 if d.get("mcpServers") else 1)' || warn ".mcp.json битый или пустой"
  log ".mcp.json: $(python3 -c 'import json;print(len(json.load(open(".mcp.json"))["mcpServers"]))') серверов"
fi
[ -f ermak-brain/index.md ] || warn "нет ermak-brain/index.md — мозг не инициализирован"
if [ -f bin/brain-boot.py ]; then
  python3 bin/brain-boot.py >/dev/null 2>&1 && log "сводка мозга собрана: ermak-brain/_meta/boot.md" || true
fi

# ── 6. лаунчер в PATH ─────────────────────────────────────────────────────
BIN_DIR="$HOME/.local/bin"
mkdir -p "$BIN_DIR"
ln -sfn "$ROOT/bin/ermak-ai.sh" "$BIN_DIR/ermak-ai"
log "лаунчер: $BIN_DIR/ermak-ai"

# ── 7. проба MCP ──────────────────────────────────────────────────────────
if [ "$SKIP_MCP" -eq 0 ] && [ -f bin/mcp_probe.py ]; then
  if [ "$LIVE_PROBE" -eq 1 ]; then
    log "живая проба MCP (initialize + tools/list)..."
    python3 bin/mcp_probe.py --live || warn "часть серверов не ответила"
  else
    log "проверка MCP (без живой пробы)..."
    python3 bin/mcp_probe.py || warn "часть серверов не настроена"
  fi
fi

echo
echo "  Инстанс ЕРМАК AI развёрнут: $ROOT"
echo
echo "  Запуск агента:      ermak-ai"
echo "  Проверка контура:   bash $ROOT/bin/mcp-health.sh"
echo "  Проба MCP:          python3 $ROOT/bin/mcp_probe.py --live"
echo "  Санитайзер:         python3 $ROOT/bin/sanitize.py --check"
echo
echo "  Перед боевой работой:"
echo "    1. впиши ключи в .mcp.json (значения FILL_ME)"
echo "    2. ключ MiniMax Code: mcode login"
echo "    3. проверь: python3 $ROOT/bin/mcp_probe.py --live"
echo
exit 0