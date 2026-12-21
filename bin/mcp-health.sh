#!/usr/bin/env bash
# Быстрая проверка контура репозитория «ЕРМАК AI».
#
# Проверяет тулчейн (python3/node/npm/git), конфиг MCP (.mcp.json),
# карту мозга (AGENTS.md, ermak-brain) и готовность серверов MCP.
# Формат строки: [OK]  проверка / [FAIL] проверка / [SKIP] проверка.
# Итог: «здоровых N, проблем M». Код возврата 1, если есть проблемы.

set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

OK_COUNT=0
BAD_COUNT=0
SKIP_COUNT=0

ok() {
    printf '[OK]  %s\n' "$*"
    OK_COUNT=$((OK_COUNT + 1))
}

bad() {
    printf '[FAIL] %s\n' "$*"
    BAD_COUNT=$((BAD_COUNT + 1))
}

skip() {
    printf '[SKIP] %s\n' "$*"
    SKIP_COUNT=$((SKIP_COUNT + 1))
}

# ver_ge <текущая версия> <требуемая минимум>
ver_ge() {
    local cur="$1"
    local need="$2"
    local IFS=.
    local -a a=($cur) b=($need)
    local i x y
    for i in 0 1 2; do
        x="${a[$i]:-0}"
        y="${b[$i]:-0}"
        x="${x//[!0-9]/}"
        y="${y//[!0-9]/}"
        x="${x:-0}"
        y="${y:-0}"
        if ((10#$x > 10#$y)); then
            return 0
        fi
        if ((10#$x < 10#$y)); then
            return 1
        fi
    done
    return 0
}

# Разбор .mcp.json: печатает COUNT <n> и по строке на сервер:
# SRV <имя> <тип> <команда> <env.PYTHON> <cwd>
parse_mcp() {
    python3 - "$1" <<'PYEOF'
import json
import sys

path = sys.argv[1]
try:
    with open(path, "r", encoding="utf-8") as fh:
        cfg = json.load(fh)
except OSError as exc:
    sys.stderr.write("не читается: %s\n" % exc)
    sys.exit(3)
except json.JSONDecodeError as exc:
    sys.stderr.write("невалидный JSON: %s\n" % exc)
    sys.exit(1)

section = cfg.get("mcpServers") if isinstance(cfg, dict) else None
if not isinstance(section, dict):
    sys.stderr.write("в .mcp.json нет секции mcpServers\n")
    sys.exit(2)

print("COUNT|%d" % len(section))
for name, item in section.items():
    if not isinstance(item, dict):
        item = {}
    cmd = str(item.get("command", "") or "")
    env = item.get("env")
    pyenv = str(env.get("PYTHON", "") or "") if isinstance(env, dict) else ""
    cwd = str(item.get("cwd", "") or "")
    args = " ".join(str(a) for a in (item.get("args") or []))
    base = cmd.rsplit("/", 1)[-1].lower()
    if base.startswith("python"):
        kind = "python"
    elif base in ("node", "npx"):
        kind = "node"
    elif "/venv/bin/" in cmd.replace("\\", "/"):
        kind = "python"
    elif base.endswith(".sh"):
        kind = "python"
    else:
        kind = "other"
    print("SRV|%s|%s|%s|%s|%s|%s" % (name, kind, cmd, pyenv, cwd, args))
PYEOF
}

# Серверы, которые ставятся по флагу (тяжёлые зависимости) — их отсутствие не считается поломкой.
OPTIONAL_SERVERS="hexstrike-ai"

is_optional() {
    local name="$1" item
    for item in $OPTIONAL_SERVERS; do
        [ "$item" = "$name" ] && return 0
    done
    return 1
}

echo "== тулчейн =="

# python3 >= 3.10
if command -v python3 >/dev/null 2>&1; then
    PY_VER="$(python3 -c 'import sys; print("%d.%d.%d" % sys.version_info[:3])' 2>/dev/null || echo "0.0.0")"
    if ver_ge "$PY_VER" "3.10"; then
        ok "python3 $PY_VER"
    else
        bad "python3 $PY_VER (нужен >= 3.10)"
    fi
else
    bad "python3: не найден"
fi

# node >= 18
if command -v node >/dev/null 2>&1; then
    NODE_VER="$(node -p 'process.versions.node' 2>/dev/null || echo "0.0.0")"
    if ver_ge "$NODE_VER" "18"; then
        ok "node $NODE_VER"
    else
        bad "node $NODE_VER (нужен >= 18)"
    fi
else
    bad "node: не найден"
fi

# npm
if command -v npm >/dev/null 2>&1; then
    ok "npm $(npm --version 2>/dev/null || echo '?')"
else
    bad "npm: не найден"
fi

# git
if command -v git >/dev/null 2>&1; then
    ok "git $(git --version 2>/dev/null | awk '{print $3}')"
else
    bad "git: не найден"
fi

echo
echo "== контур репозитория =="

MCP_JSON="$ROOT/.mcp.json"
MCP_ROWS=""
MCP_COUNT=0

if [ -f "$MCP_JSON" ]; then
    if ! command -v python3 >/dev/null 2>&1; then
        skip ".mcp.json: есть, но без python3 не проверить"
    elif MCP_OUT="$(parse_mcp "$MCP_JSON" 2>&1)"; then
        MCP_COUNT="$(printf '%s\n' "$MCP_OUT" | sed -n 's/^COUNT|//p' | head -n1)"
        MCP_COUNT="${MCP_COUNT:-0}"
        MCP_ROWS="$(printf '%s\n' "$MCP_OUT" | sed -n 's/^SRV|//p')"
        ok ".mcp.json: валидный JSON, серверов $MCP_COUNT"
    else
        bad ".mcp.json: $MCP_OUT"
    fi
else
    bad ".mcp.json: не найден ($MCP_JSON)"
fi

if [ -f "$ROOT/AGENTS.md" ]; then
    ok "AGENTS.md"
else
    bad "AGENTS.md: не найден"
fi

if [ -f "$ROOT/ermak-brain/index.md" ]; then
    ok "ermak-brain/index.md"
else
    bad "ermak-brain/index.md: не найден"
fi

if [ -f "$ROOT/ermak-brain/_meta/boot.md" ]; then
    ok "ermak-brain/_meta/boot.md"
else
    bad "ermak-brain/_meta/boot.md: не найден"
fi

echo
echo "== серверы MCP =="

if [ -z "$MCP_ROWS" ]; then
    skip "серверы MCP: список пуст (нет разобранного .mcp.json)"
else
    while IFS='|' read -r name kind cmd pyenv cwd args; do
        [ -n "${name:-}" ] || continue
        case "$kind" in
        python)
            if [ -n "$pyenv" ]; then
                py_path="$pyenv"
                case "$py_path" in
                /*) ;;
                *) py_path="$ROOT/$py_path" ;;
                esac
                if [ -x "$py_path" ]; then
                    ok "$name: интерпретатор $py_path (env.PYTHON)"
                else
                    bad "$name: env.PYTHON указывает на $py_path — нет такого файла"
                fi
            elif [ -x "$ROOT/mcp-servers/$name/venv/bin/python" ]; then
                ok "$name: интерпретатор $ROOT/mcp-servers/$name/venv/bin/python (venv)"
            elif case "$cmd" in */venv/bin/*) true ;; *) false ;; esac; then
                py_dir="${cmd%/*}"
                case "$py_dir" in
                /*) ;;
                *) py_dir="$ROOT/$py_dir" ;;
                esac
                if [ -x "$py_dir/python" ]; then
                    ok "$name: интерпретатор $py_dir/python (venv рядом с командой)"
                elif is_optional "$name"; then
                    skip "$name: тяжёлый сервер — поставь: bash install.sh --with-heavy"
                else
                    bad "$name: команда $cmd указывает на venv, но интерпретатора нет"
                fi
            elif command -v python3 >/dev/null 2>&1; then
                ok "$name: интерпретатор $(command -v python3)"
            elif command -v python >/dev/null 2>&1; then
                ok "$name: интерпретатор $(command -v python)"
            else
                bad "$name: нет интерпретатора (PATH или venv)"
            fi
            ;;
        node)
            if [ -n "$cmd" ] && command -v "$cmd" >/dev/null 2>&1; then
                ok "$name: $cmd в PATH"
            else
                bad "$name: $cmd не найден в PATH"
            fi
            nm=""
            if [ -z "$nm" ] && [ -n "${args:-}" ]; then
                for a in $args; do
                    case "$a" in
                    *node_modules*) nm="${a%%/node_modules/*}/node_modules"; break ;;
                    *.js|*.mjs|*.cjs)
                        sdir="${a%/*}"
                        case "$sdir" in
                        /*) ;;
                        *) sdir="$ROOT/$sdir" ;;
                        esac
                        [ -d "$sdir/node_modules" ] && nm="$sdir/node_modules"
                        break ;;
                    esac
                done
            fi
            for cand in "$ROOT/mcp-servers/$name/node_modules" "$ROOT/node_modules"; do
                if [ -d "$cand" ]; then
                    nm="$cand"
                    break
                fi
            done
            if [ -z "$nm" ] && [ -n "${args:-}" ]; then
                for a in $args; do
                    case "$a" in
                    *node_modules*) nm="${a%%/node_modules/*}/node_modules"; break ;;
                    esac
                done
            fi
            if [ -z "$nm" ] && [ -n "$cwd" ]; then
                case "$cwd" in
                /*) cand_dir="$cwd" ;;
                *) cand_dir="$ROOT/$cwd" ;;
                esac
                if [ -d "$cand_dir/node_modules" ]; then
                    nm="$cand_dir/node_modules"
                fi
            fi
            if [ -n "$nm" ]; then
                ok "$name: node_modules $nm"
            elif [ -f "$ROOT/mcp-servers/$name/package.json" ]; then
                bad "$name: node_modules отсутствует (зависимости не установлены)"
            else
                skip "$name: локальных зависимостей нет"
            fi
            ;;
        *)
            skip "$name: тип команды неизвестен ($cmd)"
            ;;
        esac
    done <<< "$MCP_ROWS"
fi

echo
echo "здоровых $OK_COUNT, проблем $BAD_COUNT, пропущено $SKIP_COUNT"

if [ "$BAD_COUNT" -gt 0 ]; then
    exit 1
fi
exit 0
