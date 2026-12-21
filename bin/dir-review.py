#!/usr/bin/env python3
"""Ревизия рабочей директории ЕРМАКА — раз в 7 дней.

Проверяет: размеры и рост, мусор, мозг (frontmatter, секреты, рабочие файлы),
бэкапы, права на секреты, хуки и метрики гигиены, сервисы.
Ничего не удаляет и не меняет — только пишет отчёт.

  python3 bin/dir-review.py            # сработает, только если прошло 2 дня
  python3 bin/dir-review.py --force    # вне плана
  python3 bin/dir-review.py --quiet    # без вывода
"""
from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import sys
from datetime import date, datetime, timedelta, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
BRAIN = ROOT / "ermak-brain"
META = BRAIN / "_meta"
ARCHIVE = ROOT / "archive"
SECRETS = ROOT / "secrets"
DOCS = ROOT / "docs"
MARK = ARCHIVE / "dir-review-last.txt"
INTERVAL_DAYS = 2
BIGDIRS = ("mcp-servers", "ERMAK NEXUS", ".local", "tools", ".venv", "node_modules")
TRASH_EXT = (".log", ".tmp", ".bak", ".old", ".swp")

SECRET_PATTERNS = [
    ("sk-ключ", re.compile(r"sk-[A-Za-z0-9]{16,}")),
    ("github-токен", re.compile(r"ghp_[A-Za-z0-9]{20,}")),
    ("bearer", re.compile(r"(?i)bearer\s+[A-Za-z0-9._-]{20,}")),
]


def human(n: float) -> str:
    for unit in ("Б", "КБ", "МБ", "ГБ"):
        if n < 1024 or unit == "ГБ":
            return f"{n:.1f} {unit}"
        n /= 1024.0
    return f"{n:.1f} ГБ"


def run(cmd: list, timeout: int = 25) -> str:
    try:
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        return (p.stdout or "").strip()
    except (OSError, subprocess.SubprocessError):
        return ""


def due() -> bool:
    try:
        last = date.fromisoformat(MARK.read_text(encoding="utf-8").strip()[:10])
    except (OSError, ValueError):
        return True
    return (date.today() - last).days >= INTERVAL_DAYS


def dir_sizes() -> list:
    out = run(["du", "-b", "--max-depth=1", str(ROOT)])
    rows = []
    for line in out.splitlines():
        parts = line.split("\t")
        if len(parts) != 2 or not parts[0].isdigit():
            continue
        name = parts[1].replace(str(ROOT) + "/", "")
        if name == str(ROOT):
            continue
        rows.append((name, int(parts[0])))
    rows.sort(key=lambda x: -x[1])
    return rows


def big_files(limit: int = 12) -> list:
    rows = []
    for base in (ROOT, ROOT / "bin", ROOT / "docs"):
        if not base.exists():
            continue
        for p in base.iterdir():
            try:
                if p.is_file() and p.stat().st_size > 1_000_000:
                    rows.append((p.name, p.stat().st_size, str(p)))
            except OSError:
                continue
    rows.sort(key=lambda x: -x[1])
    return rows[:limit]


def junk() -> list:
    rows = []
    cutoff = (datetime.now(timezone.utc) - timedelta(days=30)).timestamp()
    for base in (ROOT, ROOT / "bin", ARCHIVE):
        if not base.exists():
            continue
        for p in base.iterdir():
            try:
                st = p.stat()
            except OSError:
                continue
            if p.is_file() and st.st_mtime < cutoff and p.suffix.lower() in TRASH_EXT:
                rows.append((p.name + " — " + human(st.st_size) + " (старше 30 дней)"))
            elif p.is_dir() and p.name in ("__pycache__", ".playwright-mcp", ".cache"):
                rows.append((p.name + "/ — кэш"))
    return rows


def brain_state() -> dict:
    notes = [p for p in BRAIN.rglob("*.md") if ".obsidian" not in str(p)]
    no_fm = []
    leaks = []
    for p in notes:
        try:
            text = p.read_text(encoding="utf-8")
        except OSError:
            continue
        if not text[:400].startswith("---"):
            no_fm.append(p.relative_to(BRAIN).as_posix())
        if "КРЕДЫ — только по запросу" in p.name:
            continue
        for label, pat in SECRET_PATTERNS:
            if pat.search(text):
                leaks.append(p.relative_to(BRAIN).as_posix() + " — " + label)
    work = {}
    for name in ("promises.md", "last_session.md", "boot.md"):
        f = META / name
        work[name] = f.stat().st_size if f.exists() else 0
    return {"notes": len(notes), "no_frontmatter": no_fm, "secret_leaks": leaks, "work": work}


def backups() -> dict:
    if not ARCHIVE.exists():
        return {"count": 0, "bytes": 0, "old": []}
    files = [p for p in ARCHIVE.rglob("*") if p.is_file()]
    total = sum(p.stat().st_size for p in files)
    cutoff = (datetime.now(timezone.utc) - timedelta(days=30)).timestamp()
    old = sorted(p.name for p in files if p.stat().st_mtime < cutoff)
    return {"count": len(files), "bytes": total, "old": old[:10]}


def perms() -> list:
    rows = []
    if SECRETS.exists():
        for p in sorted(SECRETS.iterdir())[:20]:
            try:
                mode = oct(p.stat().st_mode & 0o777)
            except OSError:
                continue
            rows.append("- " + p.name + " — " + mode + " (" + ("папка" if p.is_dir() else "файл") + ")")
    cred = META / "КРЕДЫ — только по запросу командира.md"
    if cred.exists():
        rows.append("- " + cred.name + " — " + oct(cred.stat().st_mode & 0o777) + " (файл)")
    return rows


def hooks_state() -> dict:
    out = {}
    user = Path.home() / ".minimax" / "hooks.json"
    if user.exists():
        try:
            d = json.loads(user.read_text(encoding="utf-8"))
            out["user_hooks"] = "включены" if d.get("enabled") else "выключены"
            out["events"] = len(d.get("hooks", {}))
        except (OSError, ValueError):
            out["user_hooks"] = "битый JSON"
    out["project_hooks"] = "есть" if (ROOT / ".minimax" / "hooks.json").exists() else "нет"
    calls = denies = 0
    m = ROOT / "archive" / "ctx-hygiene" / "metrics.jsonl"
    if m.exists():
        for line in m.read_text(encoding="utf-8").splitlines():
            try:
                r = json.loads(line)
            except ValueError:
                continue
            if r.get("ev") == "PreToolUse":
                calls += 1
                if r.get("verdict") == "deny":
                    denies += 1
    out["hygiene_calls"] = calls
    out["hygiene_denied"] = denies
    return out


def services() -> dict:
    port = run(["bash", "-lc", "ss -ltn 2>/dev/null | grep -c 8787"], timeout=10)
    return {
        "cron": run(["systemctl", "is-active", "cron"], timeout=8) or "?",
        "nexus_unit": run(["systemctl", "--user", "is-active", "ermak-nexus.service"], timeout=8) or "нет",
        "port_8787": "слушается" if port.strip() == "1" else "молчит",
    }


def build() -> str:
    today = date.today().isoformat()
    sizes = dir_sizes()
    brain = brain_state()
    bk = backups()
    big = big_files()
    L = []
    L.append("# Ревизия директории — " + today)
    L.append("")
    L.append("Проверено: " + datetime.now().strftime("%H:%M") + " · интервал " + str(INTERVAL_DAYS) + " дней")
    L.append("")
    L.append("## Размеры")
    L.append("")
    L.append("| Каталог | Размер |")
    L.append("|---|---:|")
    for name, size in sizes[:14]:
        tail = " (тяжёлый, не трогаем)" if name in BIGDIRS else ""
        L.append("| " + name + tail + " | " + human(size) + " |")
    L.append("")
    L.append("## Крупные файлы (корень, bin, docs)")
    L.append("")
    if big:
        L.append("| Файл | Размер | Путь |")
        L.append("|---|---:|---|")
        for name, size, path in big:
            L.append("| " + name + " | " + human(size) + " | " + path + " |")
    else:
        L.append("Крупных файлов нет.")
    L.append("")
    L.append("## Мусор")
    L.append("")
    j = junk()
    if j:
        for row in j:
            L.append("- " + row)
    else:
        L.append("Чисто.")
    L.append("")
    L.append("## Мозг")
    L.append("")
    L.append("- заметок: " + str(brain["notes"]))
    L.append("- без frontmatter: " + str(len(brain["no_frontmatter"])))
    L.append("- утечек секретов: " + str(len(brain["secret_leaks"])))
    for leak in brain["secret_leaks"][:8]:
        L.append("  - " + leak)
    L.append("")
    L.append("| Рабочий файл | Байт |")
    L.append("|---|---:|")
    for name, size in brain["work"].items():
        L.append("| " + name + " | " + str(size) + " |")
    L.append("")
    L.append("## Архив и бэкапы")
    L.append("")
    L.append("- файлов: " + str(bk["count"]) + " · суммарно " + human(bk["bytes"]))
    L.append("- старше 30 дней: " + (", ".join(bk["old"]) if bk["old"] else "нет"))
    L.append("")
    L.append("## Права на секреты")
    L.append("")
    for row in perms():
        L.append(row)
    L.append("")
    L.append("## Хуки и гигиена")
    L.append("")
    for k, v in hooks_state().items():
        L.append("- " + k + ": " + str(v))
    L.append("")
    L.append("## Сервисы")
    L.append("")
    for k, v in services().items():
        L.append("- " + k + ": " + str(v))
    L.append("")
    L.append("## Вердикт")
    L.append("")
    alerts = []
    if brain["no_frontmatter"]:
        alerts.append("заметки без frontmatter")
    if brain["secret_leaks"]:
        alerts.append("возможные секреты в заметках")
    if brain["work"].get("promises.md", 0) > 60000:
        alerts.append("promises.md распух — пора уселять")
    if brain["work"].get("last_session.md", 0) > 60000:
        alerts.append("last_session.md распух — пора уселять")
    if bk["bytes"] > 500000000:
        alerts.append("архив больше 500 МБ")
    L.append("Порядок" if not alerts else "Требует внимания: " + ", ".join(alerts))
    L.append("")
    L.append("_Ревизия ничего не удаляет и не меняет — только отчёт._")
    return "\n".join(L) + "\n"


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--force", action="store_true")
    ap.add_argument("--quiet", action="store_true")
    args = ap.parse_args()
    if not args.force and not due():
        if not args.quiet:
            print("ревизия не пора: последняя " + MARK.read_text(encoding="utf-8").strip()[:10])
        return 0
    text = build()
    DOCS.mkdir(parents=True, exist_ok=True)
    out = DOCS / ("ревизия-" + date.today().isoformat() + ".md")
    out.write_text(text, encoding="utf-8")
    ARCHIVE.mkdir(parents=True, exist_ok=True)
    MARK.write_text(date.today().isoformat() + "\n", encoding="utf-8")
    if not args.quiet:
        print("ревизия: " + str(out))
    return 0


if __name__ == "__main__":
    sys.exit(main())
