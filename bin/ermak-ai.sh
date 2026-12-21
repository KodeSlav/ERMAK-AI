#!/usr/bin/env bash
# 🪓 ermak-ai.sh — запуск сессии агента ЕРМАК AI (MiniMax Code CLI).
#
#   ermak-ai                  # интерактивная сессия в корне инстанса
#   ermak-ai "проверь цель"    # разовый промпт
#
# Запускает MiniMax Code в корне инстанса, чтобы он подхватил AGENTS.md
# (мастер-инструкцию) и мозг (ermak-brain/).

set -uo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
MCODE="${ERMAK_MCODE:-$HOME/.minimax-code/bin/mcode}"

if [ ! -x "$MCODE" ]; then MCODE="$(command -v mcode 2>/dev/null || true)"; fi
if [ -z "${MCODE:-}" ] || [ ! -x "$MCODE" ]; then
  echo "ЕРМАК AI — MiniMax Code CLI не найден." >&2
  echo "  поставь:  npm install -g --prefix ~/.minimax-code @minimax-ai/code@latest" >&2
  exit 1
fi

export ERMAK_ROOT="$ROOT"
export ERMAK_BRAIN="${ERMAK_BRAIN:-$ROOT/ermak-brain}"

cd "$ROOT" || exit 1
exec "$MCODE" "$@"