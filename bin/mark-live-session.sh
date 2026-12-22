#!/usr/bin/env bash
# 🪓 mark-live-session.sh — пометить ТЕКУЩУЮ сессию как живую.
# Будильник ТГ-чата (ermak-tg-alarm.service) доставляет адресные сообщения
# сюда, а не в отдельную watch-сессию.
set -euo pipefail
SID="${1:-}"
if [[ -z "$SID" ]]; then
 echo "usage: mark-live-session.sh <sessionId> [cwd]" >&2
 exit 2
fi
CWD="${2:-$PWD}"
printf '%s\n' "$SID" > /tmp/ermak-live-session.id
printf '%s\n' "$CWD" > /tmp/ermak-live-session.cwd
echo "🪓 живая сессия: $SID cwd: $CWD"
if command -v curl >/dev/null 2>&1; then
fi
