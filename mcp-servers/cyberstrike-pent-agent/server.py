#!/usr/bin/env python3
"""
Pent Claude Agent MCP Server - сервер пентест-инженера через MCP

Через MCP-протокол выставлены AI-возможности пентеста: CyberStrikeAI может поручить pent_claude_agent задачу по тестированию.
Внутри pent_claude_agent работает Claude Agent SDK - свои MCP, свои инструменты, отдельный инженер по тестированию.

Зависимости: pip install mcp claude-agent-sdk (или взять venv проекта)
Запуск: python server.py [--config /path/to/config.yaml]
"""

from __future__ import annotations

import argparse
import asyncio
import os
from typing import Any

import yaml
from mcp.server.fastmcp import FastMCP

# Отложенный импорт: без SDK сервер не должен падать на старте
_claude_sdk_available = False
try:
    from claude_agent_sdk import ClaudeAgentOptions, query

    _claude_sdk_available = True
except ImportError:
    pass

# ---------------------------------------------------------------------------
# Пути и конфигурация
# ---------------------------------------------------------------------------

SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
PROJECT_ROOT = os.path.dirname(os.path.dirname(SCRIPT_DIR))
_DEFAULT_CONFIG_PATH = os.path.join(SCRIPT_DIR, "pent_claude_agent_config.yaml")

# Состояние агента (простое, в памяти - для status)
_last_task: str | None = None
_last_result: str | None = None
_task_count: int = 0


def _load_config(config_path: str | None) -> dict[str, Any]:
    """Загрузить YAML-конфиг и слить его с умолчаниями."""
    defaults: dict[str, Any] = {
        "cwd": PROJECT_ROOT,
        "allowed_tools": ["Read", "Write", "Bash", "Grep", "Glob"],
        "env": {
            "CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC": "1",
            "DISABLE_TELEMETRY": "1",
            "DISABLE_ERROR_REPORTING": "1",
            "DISABLE_BUG_COMMAND": "1",
        },
        "mcp_servers": {},
        "system_prompt": (
            "Ты - профессиональный инженер по тестированию на проникновение. По задаче человека проведи тестирование, разбор уязвимостей, сбор информации и прочее."
            "Действуй по шагам, выдавай ясный воспроизводимый результат. Только в рамках авторизованного периметра."
        ),
    }
    path = config_path or os.environ.get("PENT_CLAUDE_AGENT_CONFIG", _DEFAULT_CONFIG_PATH)
    if not os.path.isfile(path):
        return defaults
    try:
        with open(path, "r", encoding="utf-8") as f:
            user = yaml.safe_load(f) or {}
        # Глубокое слияние
        def merge(base: dict, override: dict) -> dict:
            out = dict(base)
            for k, v in override.items():
                if k in out and isinstance(out[k], dict) and isinstance(v, dict):
                    out[k] = merge(out[k], v)
                else:
                    out[k] = v
            return out

        return merge(defaults, user)
    except Exception:
        return defaults


def _resolve_path(s: str) -> str:
    """Разобрать плейсхолдеры путей."""
    return s.replace("${PROJECT_ROOT}", PROJECT_ROOT).replace("${SCRIPT_DIR}", SCRIPT_DIR)


def _build_agent_options(config: dict[str, Any], cwd_override: str | None = None) -> ClaudeAgentOptions:
    """Собрать ClaudeAgentOptions из конфига."""
    raw_cwd = cwd_override or config.get("cwd", PROJECT_ROOT)
    cwd = _resolve_path(str(raw_cwd)) if isinstance(raw_cwd, str) else str(raw_cwd)
    env = dict(os.environ)
    env.update(config.get("env", {}))
    mcp_servers = config.get("mcp_servers") or {}
    # Разобрать плейсхолдеры путей
    for name, cfg in list(mcp_servers.items()):
        if isinstance(cfg, dict):
            args = cfg.get("args") or []
            cfg = dict(cfg)
            cfg["args"] = [_resolve_path(str(a)) for a in args]
            mcp_servers[name] = cfg

    return ClaudeAgentOptions(
        cwd=cwd,
        allowed_tools=config.get("allowed_tools", ["Read", "Write", "Bash", "Grep", "Glob"]),
        disallowed_tools=config.get("disallowed_tools", []),
        mcp_servers=mcp_servers,
        env=env,
        system_prompt=config.get("system_prompt"),
        setting_sources=config.get("setting_sources", ["user", "project"]),
    )


async def _run_claude_agent(prompt: str, config_path: str | None = None, cwd: str | None = None) -> str:
    """Внутреннее выполнение Claude Agent, возвращаем текст последнего хода."""
    global _last_task, _last_result, _task_count
    _last_task = prompt
    _task_count += 1

    if not _claude_sdk_available:
        _last_result = "Ошибка: не установлен claude-agent-sdk, выполни pip install claude-agent-sdk"
        return _last_result

    config = _load_config(config_path)
    options = _build_agent_options(config, cwd_override=cwd)

    messages: list[Any] = []
    try:
        async for message in query(prompt=prompt, options=options):
            messages.append(message)
    except Exception as e:
        _last_result = f"Ошибка выполнения агента: {e}"
        return _last_result

    if not messages:
        _last_result = "(пусто)"
        return _last_result

    # При нескольких итерациях берём последний ResultMessage (последняя волна результатов)
    result_msgs = [m for m in messages if hasattr(m, "result") and getattr(m, "result", None) is not None]
    last = result_msgs[-1] if result_msgs else messages[-1]
        # Достаём текст: приоритет у ResultMessage.result, metadata не тащим
    if hasattr(last, "result") and last.result is not None:
        text = last.result
    elif hasattr(last, "content") and last.content:
        parts = []
        for block in last.content:
            if hasattr(block, "text") and block.text:
                parts.append(block.text)
        text = "\n".join(parts) if parts else "(пусто)"
    else:
        text = "(пусто)"
    _last_result = text
    return _last_result


# ---------------------------------------------------------------------------
# MCP-сервис и инструменты
# ---------------------------------------------------------------------------

app = FastMCP(
    name="pent-claude-agent",
    instructions="Пентест-агент MCP: получает задачу, внутри поднимает Claude Agent и тот работает как инженер по тестированию.",
)


@app.tool(
    description="Выполнить пентест-задачу. После постановки задачи pent_claude_agent работает как самостоятельный инженер по тестированию: сканирование портов, поиск уязвимостей, Web-тестирование, сбор информации.",
)
async def pent_claude_run_pentest_task(task: str) -> str:
    """Run a penetration testing task. The agent executes independently and returns results."""
    return await _run_claude_agent(task)


@app.tool(
    description="Разобрать уязвимость. На вход - описание, PoC, зона влияния; агент даёт профессиональный разбор и рекомендации по исправлению.",
)
async def pent_claude_analyze_vulnerability(vuln_info: str) -> str:
    """Analyze vulnerability information and provide remediation suggestions."""
    prompt = f"Разбери профессионально информацию об уязвимости: уровень риска, зона влияния, способ эксплуатации, рекомендации по исправлению.\n\n{vuln_info}"
    return await _run_claude_agent(prompt)


@app.tool(
    description="Выполнить указанную задачу. Универсальный вход: агент сам подберёт нужные инструменты и методы.",
)
async def pent_agent_execute(task: str) -> str:
    """Execute a task. The agent chooses appropriate tools and methods."""
    return await _run_claude_agent(task)


@app.tool(
    description="Провести диагностику безопасности цели. Принимает URL, IP, домен - агент делает первичную оценку и разведку.",
)
async def pent_agent_diagnose(target: str) -> str:
    """Diagnose a target (URL, IP, domain) for security assessment."""
    prompt = f"Проведи диагностику безопасности и первичную оценку цели: {target}\n\nПроверь доступность, открытые сервисы, типовые поверхности атаки."
    return await _run_claude_agent(prompt)


@app.tool(
    description="Текущее состояние pent_claude_agent: последняя задача, сводка результата, число выполнений.",
)
def pent_claude_status() -> str:
    """Get the current status of pent_claude_agent."""
    global _last_task, _last_result, _task_count
    lines = [
        f"Выполнено задач: {_task_count}",
        f"Последняя задача: {_last_task or '-'}",
        f"Сводка последнего результата: {(str(_last_result or '-')[:200] + '...') if _last_result and len(str(_last_result)) > 200 else (_last_result or '-')}",
        f"Claude SDK доступен: {_claude_sdk_available}",
    ]
    return "\n".join(lines)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Pent Claude Agent MCP Server")
    parser.add_argument(
        "--config",
        default=None,
        help="Path to pent_claude_agent config YAML (env: PENT_CLAUDE_AGENT_CONFIG)",
    )
    args, _ = parser.parse_known_args()
    # Путь к конфигу сохраняем в окружении - пригодится при вызове инструментов
    if args.config:
        os.environ["PENT_CLAUDE_AGENT_CONFIG"] = args.config
    app.run(transport="stdio")
