#!/usr/bin/env python3
"""
maigret-mcp — MCP-обёртка над maigret (OSINT по username).
Сам maigret MCP не поставляет: в pipx-пакете только CLI (maigret 0.6.6, база 5897 сайтов).
Кликает бинарь pipx-венва, парсит его JSON-отчёт.

Инструменты: username-поиск, разведка одного URL, поиск по базе сайтов,
извлечение данных с профиля (socid-extractor), статистика, диагностика сети.
"""
from __future__ import annotations

import json
import os
import re
import subprocess
import tempfile
from pathlib import Path

from mcp.server.fastmcp import FastMCP

MAIGRET_BIN = os.path.expanduser(
    "~/.local/share/pipx/venvs/maigret/bin/maigret"
)
REPORTS_DIR = Path(os.path.expanduser("~/reports"))
# Актуальная база — не в пакете, а в ~/.maigret/data.json (maigret обновляет её сам).
# В site-packages лежит устаревший снимок, поэтому берём пользовательскую, с фолбэком.
DB_FILE = Path(os.path.expanduser("~/.maigret/data.json"))
if not DB_FILE.exists():
    _pkg = sorted(Path(os.path.expanduser(
        "~/.local/share/pipx/venvs/maigret/lib")).glob(
        "python*/site-packages/maigret/resources/data.json"))
    DB_FILE = _pkg[-1] if _pkg else None

mcp = FastMCP("maigret-mcp")

# username может содержать почти что угодно — но не пробелы и не shell-метасимволы,
# потому что CLI собирает строку. Валидируем жёстко, а не экранируем.
SAFE = re.compile(r"^[A-Za-z0-9._\-]{1,64}$")
# Сайты/теги идут в --site/--tags — там же свой допуск
SAFE_SLUG = re.compile(r"^[A-Za-z0-9._,\- ]{1,200}$")


def _check_bin() -> None:
    if not Path(MAIGRET_BIN).exists():
        raise RuntimeError(
            f"maigret не найден по пути {MAIGRET_BIN}. Ожидался pipx-вент."
        )


def _run(args: list[str], timeout: int = 600) -> tuple[int, str, str]:
    _check_bin()
    cmd = [MAIGRET_BIN, *args, "--no-color", "--no-progressbar"]
    try:
        p = subprocess.run(
            cmd, capture_output=True, text=True, timeout=timeout, errors="replace"
        )
    except subprocess.TimeoutExpired:
        return 124, "", f"таймаут {timeout}s — уменьши scope через top_sites/tags"
    return p.returncode, p.stdout, p.stderr


def _site_db() -> dict:
    if DB_FILE is None or not DB_FILE.exists():
        return {}
    try:
        return json.loads(DB_FILE.read_text(encoding="utf-8"))
    except Exception:
        return {}


def _dns_flag() -> list[str]:
    """
    На этой машине системный DNS гасит часть запросов (aiodns не дотягивается),
    maigret сам на это ругается. По умолчанию берём threaded-резолвер.
    """
    return [] if os.environ.get("MAIGRET_ASYNC_DNS") == "1" else ["--dns-resolver", "threaded"]


@mcp.tool()
def maigret_search(
    username: str,
    top_sites: int = 0,
    tags: str = "",
    site: str = "",
    timeout: int = 30,
    enrich: bool = False,
    recursive: bool = False,
) -> dict:
    """
    Поиск аккаунтов по username. Возвращает ТОЛЬКО найденные (Claimed) сайты.

    username: ник для поиска (A-Za-z0-9._-)
    top_sites: 0 = вся база (медленно), 50-500 = урезать для скорости
    tags: фильтр по тегам, напр. "shopping,gaming" или "ru,us"
    site: только конкретные сайты, напр. "GitHub,Reddit"
    timeout: таймаут на запрос к сайту, сек
    enrich: дёргать вторичные API профилей (больше HTTP-трафика, больше данных)
    recursive: искать дополнительные юзернеймы на найденных страницах
    """
    if not SAFE.match(username):
        raise ValueError(
            f"недопустимый username {username!r}: только A-Za-z0-9._- , до 64 символов"
        )
    if tags and not SAFE_SLUG.match(tags):
        raise ValueError("недопустимые tags")
    if site and not SAFE_SLUG.match(site):
        raise ValueError("недопустимое поле site")

    REPORTS_DIR.mkdir(parents=True, exist_ok=True)
    args = [username, "-J", "simple", "--timeout", str(timeout), "--retries", "1",
            "--no-autoupdate", "--print-not-found", "--print-errors", *_dns_flag()]
    if top_sites:
        args += ["--top-sites", str(top_sites)]
    if tags:
        args += ["--tags", tags]
    if site:
        args += ["--site", site]
    if enrich:
        args += ["--enrich"]
    if not recursive:
        args += ["--no-recursion", "--no-extracting"]

    rc, out, err = _run(args)
    report = REPORTS_DIR / f"report_{username}_simple.json"
    if not report.exists():
        raise RuntimeError(f"maigret rc={rc}, отчёта нет\n{out[-1500:]}\n{err[-800:]}")

    # Реальный охват maigret пишет одной из двух строк:
    #   "[-] Starting a search on top 58 sites from the Maigret database..."
    #   "[-] Checking username X on:"  (полный прогон — считаем сами строки статуса)
    # ВАЖНО: строка "Using sites database: ... (6206 sites)" — это РАЗМЕР БАЗЫ, не охват.
    checked = None
    m = re.search(r"Starting a search on top (\d+) sites", out)
    if m:
        checked = int(m.group(1))
    else:
        after = out.split("Checking username", 1)
        if len(after) == 2:
            checked = len(re.findall(r"^\[[\+\-\?]\]", after[1], re.M))

    data = json.loads(report.read_text(encoding="utf-8"))
    found, errors = {}, {}
    for name, rec in data.items():
        st = rec.get("status", {}) or {}
        if st.get("status") == "Claimed":
            found[name] = {
                "url_user": rec.get("url_user"),
                "http_status": rec.get("http_status"),
                "rank": rec.get("rank"),
                "tags": st.get("tags", []),
                "ids": st.get("ids") or {},
            }
        elif st.get("status") == "Claimed" or rec.get("status", {}).get("status") == "Error":
            errors[name] = st.get("status")

    # блокеры сети вытаскиваем из stderr/stdout — иначе молчаливый пустой результат
    blockers = []
    for line in (out + "\n" + err).splitlines():
        if re.search(r"Too many errors|Connecting failure|Bot protection|Dns resolution", line):
            blockers.append(line.strip()[:220])

    return {
        "username": username,
        "found_count": len(found),
        # ВНИМАНИЕ: maigret пишет в simple-отчёт только Claimed + Error записи,
        # поэтому это НЕ число проверенных сайтов. Реальный охват смотри в stdout.
        "entries_in_report": len(data),
        "sites_checked": checked,
        "db_total_sites": len(_site_db().get("sites", {})),
        "found": found,
        "countries": sorted({t for r in found.values() for t in r.get("tags", []) if len(t) == 2}),
        "network_blockers": blockers[:6],
        "report_path": str(report),
        "caveat": ("sites_checked — это сколько сайтов maigret РЕАЛЬНО опросил, а не размер базы. "
                   "Разница до db_total_sites = антибот (Cloudflare/слайдшары) и DNS-сбои; "
                   "причины в network_blockers. Пустой found при большой базе ≠ отсутствия аккаунта."),
    }


@mcp.tool()
def maigret_check_url(url: str) -> dict:
    """
    Проверить ОДИН URL профиля: жив ли аккаунт, что на странице, какие id извлекаются.
    Быстрый точечный вопрос вместо полного прогона по 5897 сайтам.
    """
    if not re.match(r"^https?://[^\s]{4,500}$", url):
        raise ValueError("нужен полный http(s):// URL")
    rc, out, err = _run(["--submit", url, "-J", "simple", "--no-autoupdate", "--no-recursion",
                         "--no-extracting", "--print-errors", *_dns_flag()], timeout=90)
    found = {}
    for line in out.splitlines():
        m = re.search(r"\[\+\]\s*(.+?):\s*(https?://\S+)", line)
        if m:
            found[m.group(1).strip()] = m.group(2)
    rc2, out2, _ = _run(["--parse", url, "--no-autoupdate"], timeout=90)
    return {
        "url": url,
        "claimed": bool(found),
        "sites": found,
        "parsed_fields": out2.strip()[:2000] if out2.strip() else None,
        "note": "claimed=False значит: аккаунта нет ИЛИ сайт не проверяется (сеть/капча). Смотри network_blockers в полном прогоне.",
    }


@mcp.tool()
def maigret_sites(
    query: str = "",
    tag: str = "",
    limit: int = 50,
) -> dict:
    """
    Поиск по базе сайтов maigret (5897 записей): что вообще можно проверить.
    query: подстрока по имени сайта. tag: фильтр по тегу.
    """
    db = _site_db().get("sites", {})
    q = query.lower().strip()
    t = tag.lower().strip()
    hits = []
    for name, meta in db.items():
        if q and q not in name.lower():
            continue
        tags = meta.get("tags", []) or []
        if t and t not in [x.lower() for x in tags]:
            continue
        hits.append({
            "site": name,
            "urlMain": meta.get("urlMain"),
            "checkType": meta.get("checkType"),
            "tags": tags,
            "alexaRank": meta.get("alexaRank"),
        })
    hits.sort(key=lambda x: (x["alexaRank"] is None, x["alexaRank"] or 10**9))
    return {
        "total_sites_in_db": len(db),
        "matched": len(hits),
        "returned": min(len(hits), limit),
        "sites": hits[:limit],
    }


@mcp.tool()
def maigret_stats() -> dict:
    """Статистика локальной базы maigret: сколько сайтов, движков, тегов."""
    data = _site_db()
    sites = data.get("sites", {})
    tags: dict[str, int] = {}
    check_types: dict[str, int] = {}
    for meta in sites.values():
        for tg in meta.get("tags", []) or []:
            tags[tg] = tags.get(tg, 0) + 1
        ct = meta.get("checkType")
        if ct:
            check_types[ct] = check_types.get(ct, 0) + 1
    top = sorted(tags.items(), key=lambda kv: -kv[1])[:25]
    return {
        "maigret_version": "0.6.6",
        "db_file": str(DB_FILE),
        "sites": len(sites),
        "engines": len(data.get("engines", {})),
        "unique_tags": len(tags),
        "check_types": check_types,
        "top_tags": [{"tag": k, "sites": v} for k, v in top],
    }


@mcp.tool()
def maigret_reports(limit: int = 20) -> dict:
    """Список сохранённых отчётов maigret в ~/reports (кто когда искался)."""
    if not REPORTS_DIR.exists():
        return {"reports_dir": str(REPORTS_DIR), "count": 0, "reports": []}
    files = sorted(REPORTS_DIR.glob("report_*_simple.json"),
                   key=lambda p: p.stat().st_mtime, reverse=True)[:limit]
    out = []
    for f in files:
        try:
            n = len(json.loads(f.read_text(encoding="utf-8")))
        except Exception:
            n = None
        import datetime as _dt
        out.append({
            "file": f.name,
            "sites_in_report": n,
            "mtime": _dt.datetime.fromtimestamp(f.stat().st_mtime).isoformat(timespec="seconds"),
            "size_kb": round(f.stat().st_size / 1024, 1),
        })
    return {"reports_dir": str(REPORTS_DIR), "count": len(out), "reports": out}


@mcp.tool()
def maigret_diagnose() -> dict:
    """Проверить сеть и инструмент: бинарь, база, DNS-резолвер, скорость."""
    import socket, time
    res: dict = {"binary": MAIGRET_BIN, "binary_exists": Path(MAIGRET_BIN).exists(),
                 "db_exists": bool(DB_FILE)}
    t0 = time.time()
    try:
        res["version"] = subprocess.run([MAIGRET_BIN, "--version"],
                                        capture_output=True, text=True, timeout=30).stdout.strip()
    except Exception as e:
        res["version_error"] = str(e)
    dns = {}
    for host in ("github.com", "www.reddit.com", "1.1.1.1"):
        t = time.time()
        try:
            socket.getaddrinfo(host, None)
            dns[host] = f"ok {round((time.time()-t)*1000)}ms"
        except Exception as e:
            dns[host] = f"FAIL {type(e).__name__}"
    res["dns"] = dns
    res["default_resolver"] = "threaded (aiodns на этой машине гаснет)"
    res["elapsed_s"] = round(time.time() - t0, 1)
    res["note"] = "29% Connecting failure = системный DNS, лечится --dns-resolver threaded (уже включён по умолчанию)"
    return res


if __name__ == "__main__":
    mcp.run()
