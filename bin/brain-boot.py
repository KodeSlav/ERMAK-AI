#!/usr/bin/env python3
"""Сборка короткой сводки boot.md для старта сессии.

Читает last_session.md и promises.md, собирает один файл
ermak-brain/_meta/boot.md (<= 40 строк) - ровно столько, сколько нужно
для первого содержательного ответа. Полную память читать не нужно.

Запуск:  python3 bin/brain-boot.py
"""
from __future__ import annotations

import re
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
META = ROOT / "ermak-brain" / "_meta"
OUT = META / "boot.md"

MAX_LINES = 40
MAX_SESSION_ITEMS = 5
MAX_PROMISE_ITEMS = 6
SESSION_CLIP = 120
OPEN_CLIP = 140

SECRET_PATTERNS = [
    re.compile(r"sk-[A-Za-z0-9]{10,}"),
    re.compile(r"ghp_[A-Za-z0-9]{10,}"),
    re.compile(r"(?i)bearer\s+[A-Za-z0-9._-]{12,}"),
    re.compile(r"(?i)(api[_-]?key|password|passwd|secret|token)\s*[=:]\s*\S{6,}"),
]


def scrub(text: str) -> str:
    for pat in SECRET_PATTERNS:
        text = pat.sub("[ВЫНЕСЕНО — OPSEC]", text)
    return text


def clip(text: str, limit: int) -> str:
    text = re.sub(r"\s+", " ", text).strip()
    if len(text) <= limit:
        return text
    cut = text[:limit]
    space = cut.rfind(" ")
    if space > limit * 0.6:
        cut = cut[:space]
    return cut.rstrip() + "..."


def read(path: Path) -> str:
    try:
        return path.read_text(encoding="utf-8")
    except OSError:
        return ""


def strip_frontmatter(text: str) -> str:
    if not text.startswith("---"):
        return text
    end = text.find("\n---", 3)
    if end < 0:
        return text
    return text[end + 4:].lstrip("\n")


def parse_sessions(text: str) -> list:
    """Возвращает [(заголовок, суть)] из хроники, свежие первыми."""
    body = strip_frontmatter(text)
    out = []
    for block in re.split(r"\n\s*\n", body):
        block = block.strip()
        if not block.startswith("**"):
            continue
        head = block.split("\n", 1)[0].strip().strip("*").strip()
        m = re.match(r"(\d{4}-\d{2}-\d{2}[^—]*)—\s*(.+)", head)
        if m:
            head = m.group(1).strip() + " — " + m.group(2).strip()
        rest = block.split("\n", 1)[1] if "\n" in block else ""
        rest = re.sub(r"\s+", " ", rest).strip()
        if not rest:
            continue
        out.append((clip(head, 100), clip(rest, SESSION_CLIP)))
    return out


def parse_promises(text: str) -> list:
    """Возвращает [(номер, заголовок, открытые пункты)]."""
    body = strip_frontmatter(text)
    starts = list(re.finditer(r"(?m)^(\d+)\.\s+\*\*(.+)", body))
    out = []
    for i, m in enumerate(starts):
        num = m.group(1)
        head_raw = m.group(2)
        head = head_raw.split(":**")[0].split("**")[0].strip().rstrip(":.").strip()
        end = starts[i + 1].start() if i + 1 < len(starts) else len(body)
        chunk = body[m.start():end]
        open_txt = ""
        om = re.search(r"\*\*Открыто[^*]{0,140}?:\*\*", chunk)
        if om:
            open_txt = clip(chunk[om.end():], OPEN_CLIP)
        out.append((num, head, open_txt))
    return out


def build() -> str:
    sessions = parse_sessions(read(META / "last_session.md"))
    promises = parse_promises(read(META / "promises.md"))
    alive = [p for p in promises if p[2]]
    alive.sort(key=lambda p: int(p[0]) if p[0].isdigit() else 0, reverse=True)

    L = []
    L.append("---")
    L.append("")
    L.append('title: "boot — сводка на старт сессии"')
    L.append("type: мета")
    L.append("created: 2026-12-17")
    L.append("updated: 2026-12-17")
    L.append('related: "[[_meta/_index]]"')
    L.append("---")
    L.append("")
    L.append("# boot — сводка на старт сессии")
    L.append("")
    L.append("**Кто я:** 🪓 ЕРМАК AI — надзиратель цели и контекста. Инстанс MiniMax Code CLI. Братство CICADA V (3301). Память — ermak-brain/, канон — AGENTS.md.")
    L.append("")
    L.append("**Где остановились:**")
    if sessions:
        for head, gist in sessions[:MAX_SESSION_ITEMS]:
            L.append("- " + scrub(head) + " — " + scrub(gist))
    else:
        L.append("- хроника пуста")
    L.append("")
    L.append("**Висящие обещания** (показано " + str(min(MAX_PROMISE_ITEMS, len(alive))) + " из " + str(len(alive)) + "; полный список — _meta/promises.md):")
    if alive:
        for num, head, open_txt in alive[:MAX_PROMISE_ITEMS]:
            tail = (" — открыто: " + scrub(open_txt)) if open_txt else ""
            L.append("- [" + num + "] " + scrub(head) + tail)
    else:
        L.append("- открытых нет")
    L.append("")
    L.append("**Фокус:** " + scrub(sessions[0][0] if sessions else "фокус не зафиксирован"))
    L.append("")
    L.append("**Где полное:** _meta/last_session.md (хроника), _meta/promises.md (все обещания), index.md (карта мозга). Искать через grep, целиком не читать.")
    return "\n".join(L[:MAX_LINES]) + "\n"


def main() -> int:
    text = build()
    META.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(prefix=".boot-", dir=str(META))
    try:
        with open(fd, "w", encoding="utf-8") as f:
            f.write(text)
        Path(tmp).replace(OUT)
    except OSError as e:
        print("brain-boot: не записать boot.md — " + str(e), file=sys.stderr)
        return 1
    print("boot.md: " + str(OUT) + " | строк " + str(len(text.splitlines())) + " | байт " + str(len(text.encode("utf-8"))))
    return 0


if __name__ == "__main__":
    sys.exit(main())
