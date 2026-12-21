#!/usr/bin/env python3
"""Проба MCP-серверов, описанных в .mcp.json.

Что делает:
  * читает <root>/.mcp.json, берёт секцию mcpServers;
  * по команде определяет тип сервера: python* — python, node/npx — node;
  * для python-сервера ищет интерпретатор (env.PYTHON из конфига, python
    в PATH, venv рядом с сервером) и проверяет, что он запускается;
  * для node-сервера проверяет node/npx в PATH и наличие зависимостей;
  * с флагом --live поднимает node-сервер и шлёт ему JSON-RPC initialize +
    tools/list по stdio, считает инструменты;
  * один сбойный сервер роняет весь прогон: строка FAIL и код возврата 1.

Зависимостей нет: только стандартная библиотека Python 3.10+.
Запуск:
    python3 bin/mcp_probe.py --root /путь/к/репо
    python3 bin/mcp_probe.py --live --only hexstrike --timeout 20
"""
from __future__ import annotations

import argparse
import json
import os
import queue
import shutil
import subprocess
import sys
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path

VERSION_TIMEOUT = 10      # проверка интерпретатора, секунд
DEFAULT_LIVE_TIMEOUT = 20  # живая проба по stdio, секунд

STATUS_OK = "OK"
STATUS_FAIL = "FAIL"
STATUS_SKIP = "SKIP"

TYPE_PYTHON = "python"
TYPE_NODE = "node"
TYPE_UNKNOWN = "неизвестно"

MCP_PROTOCOL_VERSION = "2024-11-05"


# --------------------------------------------------------------- модели


@dataclass
class ServerResult:
    name: str
    kind: str
    status: str
    detail: str = ""
    tools: int | None = None

    def as_dict(self) -> dict:
        data = {
            "name": self.name,
            "type": self.kind,
            "status": self.status,
            "detail": self.detail,
        }
        if self.tools is not None:
            data["tools"] = self.tools
        return data


@dataclass
class ServerSpec:
    name: str
    command: str = ""
    args: list = field(default_factory=list)
    env: dict = field(default_factory=dict)
    cwd: str | None = None


# ------------------------------------------------------------- утилиты


def version_of(cmd: list[str], timeout: int) -> str | None:
    """Прогнать команду и вернуть её вывод (stdout+stderr)."""
    try:
        proc = subprocess.run(
            cmd, capture_output=True, text=True, timeout=timeout,
            stdin=subprocess.DEVNULL, errors="replace")
    except (OSError, subprocess.SubprocessError):
        return None
    out = (proc.stdout or "").strip()
    err = (proc.stderr or "").strip()
    text = out or err
    return text.splitlines()[0].strip() if text else ""


def resolve_interpreter(root: Path, spec: ServerSpec) -> list[tuple[str, Path]]:
    """Кандидаты интерпретатора для python-сервера, в порядке приоритета."""
    candidates: list[tuple[str, Path]] = []

    # интерпретатор рядом с командой: .../venv/bin/<скрипт> -> .../venv/bin/python
    cmd = Path(spec.command or "")
    if cmd.name:
        candidates.append(("рядом с командой", cmd.parent / "python"))

    # venv сервера по имени
    candidates.append(
        ("venv", root / "mcp-servers" / spec.name / "venv" / "bin" / "python"))

    for exe in ("python", "python3"):
        found = shutil.which(exe)
        if found:
            candidates.append(("PATH:" + exe, Path(found)))
    return candidates


def check_python(root: Path, spec: ServerSpec) -> ServerResult:
    """Проверить интерпретатор python-сервера."""
    # Явно заданный env.PYTHON — источник истины: если он сломан, сервер
    # считается битым, а не тихо падает на интерпретатор из PATH.
    py_env = str(spec.env.get("PYTHON", "")).strip()
    if py_env:
        path = Path(py_env).expanduser()
        if not path.is_absolute():
            found = shutil.which(py_env)
            if not found:
                return ServerResult(
                    spec.name, TYPE_PYTHON, STATUS_FAIL,
                    f"env.PYTHON={py_env}: исполняемый файл не найден")
            path = Path(found)
        if not path.is_file() or not os.access(path, os.X_OK):
            return ServerResult(
                spec.name, TYPE_PYTHON, STATUS_FAIL,
                f"env.PYTHON={py_env}: файл не найден или не исполняемый")
        version = version_of([str(path), "--version"], VERSION_TIMEOUT)
        if version is None:
            return ServerResult(
                spec.name, TYPE_PYTHON, STATUS_FAIL,
                f"env.PYTHON={py_env}: интерпретатор не запускается")
        return ServerResult(
            spec.name, TYPE_PYTHON, STATUS_OK,
            f"{path} — {version} (env.PYTHON)")

    for origin, path in resolve_interpreter(root, spec):
        if not path.is_file():
            continue
        if not os.access(path, os.X_OK):
            continue
        version = version_of([str(path), "--version"], VERSION_TIMEOUT)
        if version is None:
            return ServerResult(
                spec.name, TYPE_PYTHON, STATUS_FAIL,
                f"интерпретатор {path} не запускается ({origin})")
        return ServerResult(
            spec.name, TYPE_PYTHON, STATUS_OK,
            f"{path} — {version} ({origin})")
    return ServerResult(
        spec.name, TYPE_PYTHON, STATUS_FAIL,
        "нет интерпретатора: ни env.PYTHON, ни python в PATH, ни venv")


def node_modules_dirs(root: Path, spec: ServerSpec) -> list[Path]:
    """Где искать локальные зависимости node-сервера."""
    dirs = []
    if spec.cwd:
        cwd = Path(spec.cwd).expanduser()
        if not cwd.is_absolute():
            cwd = root / cwd
        dirs.append(cwd / "node_modules")
    dirs.append(root / "mcp-servers" / spec.name / "node_modules")
    dirs.append(root / "node_modules")
    # зависимости могут лежать по пути самого скрипта: ./.local/node_modules/...
    for arg in spec.args:
        s = str(arg).replace("\\", "/")
        if "node_modules" not in s:
            continue
        parts = Path(s).parts
        idx = next((i for i, p in enumerate(parts) if p == "node_modules"), None)
        if idx is None:
            continue
        cand = Path(*parts[: idx + 1])
        dirs.append(cand if cand.is_absolute() else root / cand)
    return dirs


def check_node(root: Path, spec: ServerSpec) -> ServerResult:
    """Проверить node-сервер: бинарь в PATH и наличие зависимостей."""
    found = shutil.which(spec.command)
    if not found:
        return ServerResult(
            spec.name, TYPE_NODE, STATUS_FAIL,
            f"{spec.command}: не найден в PATH")

    version = version_of([found, "--version"], VERSION_TIMEOUT) or ""
    notes = [f"{spec.command} {version}".strip()]

    node_path = str(spec.env.get("NODE_PATH", "")).strip()
    if node_path:
        notes.append(f"NODE_PATH={node_path}")

    local = [d for d in node_modules_dirs(root, spec) if d.is_dir()]
    if local:
        notes.append(f"node_modules: {local[0]}")
    else:
        notes.append("node_modules не найден")

    return ServerResult(spec.name, TYPE_NODE, STATUS_OK, ", ".join(notes))


def live_probe_node(root: Path, spec: ServerSpec, timeout: int) -> ServerResult:
    """Живая проба node-сервера: initialize + tools/list по stdio."""
    argv = [spec.command] + [str(a) for a in spec.args]
    cwd = root
    if spec.cwd:
        candidate = Path(spec.cwd).expanduser()
        cwd = candidate if candidate.is_absolute() else root / candidate
    if not cwd.is_dir():
        cwd = root

    env = os.environ.copy()
    for key, value in spec.env.items():
        env[str(key)] = str(value)

    try:
        proc = subprocess.Popen(
            argv, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL, cwd=str(cwd), env=env,
            text=True, bufsize=1)
    except OSError as exc:
        return ServerResult(
            spec.name, TYPE_NODE, STATUS_FAIL, f"не запустился: {exc}")

    lines: queue.Queue = queue.Queue()

    def reader() -> None:
        try:
            for line in proc.stdout:
                lines.put(line)
        except (OSError, ValueError):
            pass
        lines.put(None)

    thread = threading.Thread(target=reader, daemon=True)
    thread.start()

    def send(payload: dict) -> None:
        try:
            proc.stdin.write(json.dumps(payload) + "\n")
            proc.stdin.flush()
        except (OSError, ValueError):
            pass

    try:
        send({"jsonrpc": "2.0", "id": 1, "method": "initialize",
              "params": {"protocolVersion": MCP_PROTOCOL_VERSION,
                         "capabilities": {},
                         "clientInfo": {"name": "mcp-probe", "version": "1.0"}}})
        send({"jsonrpc": "2.0", "method": "notifications/initialized",
              "params": {}})
        send({"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}})

        deadline = time.monotonic() + timeout
        tools = None
        while True:
            left = deadline - time.monotonic()
            if left <= 0:
                return ServerResult(
                    spec.name, TYPE_NODE, STATUS_FAIL,
                    f"таймаут {timeout} с на tools/list")
            try:
                line = lines.get(timeout=left)
            except queue.Empty:
                return ServerResult(
                    spec.name, TYPE_NODE, STATUS_FAIL,
                    f"таймаут {timeout} с на tools/list")
            if line is None:
                return ServerResult(
                    spec.name, TYPE_NODE, STATUS_FAIL,
                    "сервер закрыл stdio без ответа")
            line = line.strip()
            if not line:
                continue
            try:
                message = json.loads(line)
            except json.JSONDecodeError:
                continue
            if not isinstance(message, dict):
                continue
            if message.get("id") != 2:
                continue
            result = message.get("result") or {}
            items = result.get("tools") or []
            tools = len(items)
            break
        detail = f"{tools} инструментов"
        return ServerResult(spec.name, TYPE_NODE, STATUS_OK, detail, tools)
    finally:
        try:
            if proc.stdin:
                proc.stdin.close()
        except (OSError, ValueError):
            pass
        try:
            proc.terminate()
            proc.wait(timeout=5)
        except (OSError, subprocess.SubprocessError):
            try:
                proc.kill()
            except OSError:
                pass


def classify(command: str) -> str:
    """Определить тип сервера по имени команды."""
    raw = (command or "").replace("\\", "/")
    base = Path(raw).name.lower()
    if base.startswith("python"):
        return TYPE_PYTHON
    if base in ("node", "npx"):
        return TYPE_NODE
    # команда внутри venv: .../venv/bin/<скрипт>
    if "/venv/bin/" in raw:
        return TYPE_PYTHON
    # шелл-лаунчер, который поднимает python-сервер
    if base.endswith(".sh"):
        return TYPE_PYTHON
    return TYPE_UNKNOWN


def load_servers(path: Path) -> tuple[dict, list]:
    """Прочитать .mcp.json. Возвращает (конфиг, список серверов)."""
    try:
        raw = path.read_text(encoding="utf-8")
    except OSError as exc:
        raise RuntimeError(f"не читается: {exc}") from exc
    try:
        config = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise RuntimeError(f"невалидный JSON: {exc}") from exc
    if not isinstance(config, dict):
        raise RuntimeError("корень .mcp.json должен быть объектом")

    section = config.get("mcpServers")
    if section is None:
        raise RuntimeError("в .mcp.json нет секции mcpServers")
    if not isinstance(section, dict):
        raise RuntimeError("секция mcpServers должна быть объектом")

    servers = []
    for name, item in section.items():
        if not isinstance(item, dict):
            servers.append(ServerSpec(name=name))
            continue
        args = item.get("args") or []
        if not isinstance(args, list):
            args = []
        env = item.get("env") or {}
        if not isinstance(env, dict):
            env = {}
        servers.append(ServerSpec(
            name=str(name),
            command=str(item.get("command", "") or ""),
            args=[str(a) for a in args],
            env={str(k): str(v) for k, v in env.items()},
            cwd=str(item["cwd"]) if item.get("cwd") else None,
        ))
    return config, servers


# ------------------------------------------------------------- вывод


def shorten(text: str, width: int) -> str:
    if len(text) <= width:
        return text
    return text[:width - 3] + "..."


def print_table(results: list) -> None:
    headers = ["сервер", "тип", "статус", "деталь"]
    widths = [26, 10, 7, 60]
    rows = [[r.name, r.kind, r.status, r.detail] for r in results]
    if not rows:
        print("серверов нет")
        return
    print(" | ".join(h.ljust(w) for h, w in zip(headers, widths)))
    print("-+-".join("-" * w for w in widths))
    for row in rows:
        cells = []
        for cell, width in zip(row, widths):
            cell = cell.replace("\n", " ")
            if len(cell) > width:
                cell = shorten(cell, width)
            cells.append(cell.ljust(width))
        print(" | ".join(cells))


# ------------------------------------------------------------- main


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="mcp_probe.py",
        description="Проба MCP-серверов из .mcp.json.",
    )
    parser.add_argument(
        "--root", type=Path, default=Path(__file__).resolve().parent.parent,
        help="корень репозитория (по умолчанию — родитель каталога скрипта)")
    parser.add_argument("--json", action="store_true",
                        help="машинный вывод в stdout")
    parser.add_argument("--only", default="",
                        help="оставить только серверы с этой подстрокой в имени")
    parser.add_argument("--live", action="store_true",
                        help="живая проба node-серверов по stdio")
    parser.add_argument("--timeout", type=int, default=DEFAULT_LIVE_TIMEOUT,
                        help=f"таймаут живой пробы, секунд "
                             f"(по умолчанию {DEFAULT_LIVE_TIMEOUT})")
    return parser


def main(argv=None) -> int:
    args = build_parser().parse_args(argv)
    root = args.root.expanduser().resolve()
    config_path = root / ".mcp.json"

    if not config_path.is_file():
        print(f"нет .mcp.json по пути {config_path}", file=sys.stderr)
        return 1

    try:
        _, servers = load_servers(config_path)
    except RuntimeError as exc:
        print(f"{config_path}: {exc}", file=sys.stderr)
        return 1

    needle = args.only.strip().lower()
    if needle:
        servers = [s for s in servers if needle in s.name.lower()]
        if not servers:
            print(f"по фильтру '{args.only}' серверов нет", file=sys.stderr)
            return 1

    results = []
    for spec in servers:
        try:
            kind = classify(spec.command)
            if kind == TYPE_PYTHON:
                result = check_python(root, spec)
                if args.live:
                    result.detail += ", живая проба не делается для python"
            elif kind == TYPE_NODE:
                result = check_node(root, spec)
                if args.live and result.status == STATUS_OK:
                    live = live_probe_node(root, spec, args.timeout)
                    result.status = live.status
                    result.detail = f"{spec.command} в PATH; {live.detail}"
                    result.tools = live.tools
            else:
                command = spec.command or "(пусто)"
                result = ServerResult(
                    spec.name, TYPE_UNKNOWN, STATUS_SKIP,
                    f"неизвестный тип команды: {command}")
        except Exception as exc:                      # noqa: BLE001
            result = ServerResult(
                spec.name, TYPE_UNKNOWN, STATUS_FAIL,
                f"ошибка пробы: {exc.__class__.__name__}: {exc}")
        results.append(result)

    ok = sum(1 for r in results if r.status == STATUS_OK)
    fail = sum(1 for r in results if r.status == STATUS_FAIL)
    skip = sum(1 for r in results if r.status == STATUS_SKIP)

    if args.json:
        print(json.dumps({
            "root": str(root),
            "mcp_json": str(config_path),
            "live": bool(args.live),
            "timeout": args.timeout,
            "servers": [r.as_dict() for r in results],
            "summary": {"ok": ok, "fail": fail, "skip": skip, "total": len(results)},
        }, ensure_ascii=False, indent=2))
    else:
        print_table(results)
        print(f"итого: {ok} OK / {fail} FAIL / {skip} SKIP")

    return 1 if fail else 0


if __name__ == "__main__":
    sys.exit(main())
