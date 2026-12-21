#!/usr/bin/env python3
"""MCP-обёртка api-recon: развед API-поверхности SPA без учётных данных.

Тонкая обёртка над скриптами из skills/api-recon (RuoJi6/ARTEX, AGPL-3.0) — сами скрипты
лежат рядом, в ../scripts, и правок не требуют. Здесь только запуск, разбор вывода и
передача параметров.

Инструменты:
  api_recon_harvest_static  — статический сбор эндпоинтов из JS-бандлов (webpack/Vite);
  api_recon_spider_mpa       — BFS-обход обычного MPA: формы, ссылки, inline-ajax;
  api_recon_extract_routes   — разбор routeMap/routeLink из скачанных чанков;
  api_recon_build_perm_tree  — восстановление дерева прав и stub-ответов из фронтовых модулей.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path
from typing import Any

from mcp.server.fastmcp import FastMCP

HERE = Path(__file__).resolve().parent
SCRIPTS = HERE.parent / "scripts"
WORKROOT = Path(os.environ.get("API_RECON_WORKDIR", str(Path.home() / "api-recon")))
PY = sys.executable
SEP = chr(47) * 2  # разделитель схемы, собираем без литерала в коде


def _target_dir(base_url: str, outdir: str) -> Path:
    """Папка результата: явная или выведенная из адреса."""
    if outdir:
        return Path(outdir).expanduser()
    host = base_url.split(SEP)[-1].strip(SEP).replace(SEP, "_")
    return WORKROOT / (host or "target")


def _run(script: str, args: list[str], outdir: Path, timeout: int = 600) -> dict[str, Any]:
    """Запустить скрипт, собрать его файлы-результаты -> отчёт для модели."""
    outdir.mkdir(parents=True, exist_ok=True)
    cmd = [PY, str(SCRIPTS / script), *args]
    try:
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout,
                           encoding="utf-8", errors="replace")
    except subprocess.TimeoutExpired:
        return {"success": False, "error": f"{script} не уложился в {timeout} с"}
    except OSError as e:
        return {"success": False, "error": f"запуск не удался: {e}"}
    files: dict[str, str] = {}
    for f in sorted(outdir.iterdir()):
        if f.is_file() and f.suffix in (".txt", ".json"):
            try:
                body = f.read_text(encoding="utf-8", errors="replace")
            except OSError:
                continue
            if f.suffix == ".json":
                try:
                    body = json.dumps(json.loads(body), ensure_ascii=False, indent=2)
                except ValueError:
                    pass
            files[f.name] = body[:20000]
    return {"success": r.returncode == 0, "exit_code": r.returncode,
            "stdout": (r.stdout or "")[-4000:], "stderr": (r.stderr or "")[-2000:],
            "outdir": str(outdir), "files": files}


app = FastMCP(
    "api-recon",
    instructions=(
        "Развед API-поверхности веб-приложений. Статический проход снимает эндпоинты из "
        "JS-бандлов (webpack/Vite, включая микрофронтенды), обход MPA вытаскивает формы и "
        "ajax-вызовы, восстановление дерева прав даёт mock-ответы, чтобы SPA показал "
        "закрытые разделы без настоящих учётных данных. Скопированные в workdir скрипты "
        "подстраиваются под конкретный сайт."
    ),
)


@app.tool()
def api_recon_harvest_static(base_url: str, outdir: str = "", user_agent: str = "", timeout: int = 600) -> str:
    """Статический сбор API-эндпоинтов из JS-бандлов целевого SPA.

    base_url — адрес приложения (обязателен), напр. https://app.example.com/.
    outdir — папка для результата (по умолчанию ~/api-recon/<домен>).
    user_agent — свой User-Agent (по умолчанию — случайный из пула браузеров).
    timeout — предел времени в секундах (по умолчанию 600).

    На выходе: api_static.txt (пути эндпоинтов), routes.txt (маршруты), paths_other.txt
    (прочие пути), chunkmap.txt (карта чанков), папка js/ с самими бандлами.
    """
    out = _target_dir(base_url, outdir)
    args = [base_url, str(out)]
    if user_agent:
        args += ["--user-agent", user_agent]
    return json.dumps(_run("harvest_static.py", args, out, timeout), ensure_ascii=False, indent=2)


@app.tool()
def api_recon_spider_mpa(base_url: str, outdir: str = "", cookie: str = "", max_pages: int = 200,
                        depth: int = 4, delay: float = 0.1, include: str = "", exclude: str = "",
                        user_agent: str = "", timeout: int = 600) -> str:
    """Обход обычного (не SPA) сайта: формы, ссылки и ajax-вызовы из inline-скриптов.

    base_url — адрес (обязателен).
    outdir — папка результата (по умолчанию ~/api-recon/<домен>).
    cookie — cookie для авторизованного обхода, напр. \"session=abc\".
    max_pages — сколько страниц обойти (по умолчанию 200).
    depth — глубина обхода (по умолчанию 4).
    delay — пауза между запросами, секунды (по умолчанию 0.1).
    include — регулярка URL, которые обходить.
    exclude — регулярка URL, которые пропускать (по умолчанию logout|signout|delete|remove|destroy).
    user_agent — свой User-Agent.
    timeout — предел времени в секундах.

    На выходе: forms.txt (METHOD action [параметры]), links.txt (URL), api_inline.txt (ajax-вызовы).
    """
    out = _target_dir(base_url, outdir)
    args = [base_url, str(out), "--max", str(max_pages), "--depth", str(depth), "--delay", str(delay)]
    if cookie:
        args += ["--cookie", cookie]
    if include:
        args += ["--include", include]
    if exclude:
        args += ["--exclude", exclude]
    if user_agent:
        args += ["--user-agent", user_agent]
    return json.dumps(_run("spider_mpa.py", args, out, timeout), ensure_ascii=False, indent=2)


@app.tool()
def api_recon_extract_routes(jsdir: str, outdir: str = "") -> str:
    """Разобрать routeMap/routeLink из папки со скачанными JS-чанками.

    jsdir — папка с бандлами (обычно out/js из harvest_static).
    outdir — куда положить route_map.json (по умолчанию рядом с jsdir).
    """
    out = Path(outdir).expanduser() if outdir else Path(jsdir).expanduser().parent
    out.mkdir(parents=True, exist_ok=True)
    return json.dumps(_run("extract_route_map.py", [str(Path(jsdir).expanduser()), str(out)], out, 120),
                     ensure_ascii=False, indent=2)


@app.tool()
def api_recon_build_perm_tree(jsdir: str, outdir: str = "", config_path: str = "",
                                role: str = "SUPER_ADMIN", timeout: int = 300) -> str:
    """Восстановить дерево прав и подготовить mock-ответы из фронтовых модулей авторизации.

    jsdir — папка с JS-чанками.
    outdir — папка результата (по умолчанию рядом с jsdir).
    config_path — config.json, в который подкладываются стабы (опционально).
    role — role_type для стаба role_permissions (по умолчанию SUPER_ADMIN).

    На выходе: route_map.json, permissions_tree.json и стабы для runtime-прохода.
    """
    out = Path(outdir).expanduser() if outdir else Path(jsdir).expanduser().parent
    out.mkdir(parents=True, exist_ok=True)
    args = [str(Path(jsdir).expanduser()), str(out)]
    if config_path:
        args += ["--config", str(Path(config_path).expanduser())]
    args += ["--role", role]
    return json.dumps(_run("build_perm_tree.py", args, out, timeout), ensure_ascii=False, indent=2)


if __name__ == "__main__":
    app.run()
