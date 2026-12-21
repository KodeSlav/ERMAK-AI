#!/bin/sh
# Пентест-агент: ключ MiniMax берём из файла секретов (не из .mcp.json), адрес — Anthropic-совместимый.
D="$(cd "$(dirname "$0")" && pwd)"
ANTHROPIC_API_KEY="$(cat "$D/data/secrets/minimax.key" 2>/dev/null)"
ANTHROPIC_BASE_URL="https://api.minimax.io/anthropic"
ANTHROPIC_MODEL="MiniMax-M3"
CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC=1
DISABLE_TELEMETRY=1
DISABLE_ERROR_REPORTING=1
export ANTHROPIC_API_KEY ANTHROPIC_BASE_URL ANTHROPIC_MODEL CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC DISABLE_TELEMETRY DISABLE_ERROR_REPORTING
exec "$D/venv/bin/python" "$D/server.py" --config "$D/config.yaml" "$@"
