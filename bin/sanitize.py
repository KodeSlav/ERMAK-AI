#!/usr/bin/env python3
"""Санитайзер секретов и личных марок в дереве репозитория.

Что делает:
  * обходит файлы по списку текстовых расширений и ищет две группы
    находок — «секрет» и «личное»;
  * --check (по умолчанию) — только докладывает, код возврата 1, если
    находки есть;
  * --fix — заменяет находки плейсхолдерами (FILL_ME, __USER__, __MAIL__,
    __LOCAL_IP__, __PROJECT__) до нулевого результата, то есть идемпотентен;
  * --json — машинный вывод, в stdout летит только JSON.

Зависимостей нет: только стандартная библиотека Python 3.10+.
Запуск:
    python3 bin/sanitize.py --root /путь/к/репо --check
    python3 bin/sanitize.py --fix
    python3 bin/sanitize.py --check --json
"""
from __future__ import annotations

import argparse
import json
import os
import re
import sys
from dataclasses import dataclass
from pathlib import Path

# ---------------------------------------------------------------- константы

MAX_FILE_SIZE = 2 * 1024 * 1024          # файлы крупнее — не трогаем
BINARY_SNIFF = 8192                      # сколько байт смотрим на нули

TEXT_SUFFIXES = {
    ".py", ".sh", ".json", ".toml", ".md", ".html", ".js", ".ts",
    ".yml", ".yaml", ".txt", ".cfg", ".conf", ".service", ".desktop",
}
TEXT_NAMES = {"Dockerfile", "Makefile"}

SKIP_DIRS = {
    ".git", ".hg", ".svn", "node_modules", "__pycache__", ".venv", "venv",
    ".mypy_cache", ".pytest_cache", ".ruff_cache", ".tox", ".idea", ".vscode",
    ".cache", ".ipynb_checkpoints", "dist", "build",
}

PLACEHOLDERS = {"FILL_ME", "__USER__", "__MAIL__", "__LOCAL_IP__", "__PROJECT__"}

# Значения, которые выглядят как секрет, но секретами не являются.
BENIGN_VALUES = {
    "true", "false", "null", "none", "nil", "void", "self", "yes", "no",
    "todo", "changeme", "xxxx", "value", "values", "string", "int", "str",
    "dict", "list", "text", "data", "info", "debug", "warning", "unknown",
    "example", "sample", "test", "dummy", "empty", "redacted", "removed",
    "hidden", "placeholder", "token", "secret", "password", "passwd", "key",
    "apikey", "api_key", "pass", "cred", "credentials", "unset",
}

# Личные марки и домашние пути собираются из кусков: сам санитайзер не должен
# содержать строки, которые обязан вычищать, иначе он засоряет сам себя.
_HOME_PREFIX = "/" + "home" + "/"
_PERSONAL_NAMES = ("kode" + "slav", "boon" + "aven")
_NAME_ALT = "|".join(re.escape(n) for n in _PERSONAL_NAMES)

# --------------------------------------------------------------- правила


@dataclass(frozen=True)
class Rule:
    """Одно правило поиска.

    group — номер группы, которую надо заменить (0 — весь матч).
    """

    label: str
    kind: str          # «секрет» или «личное»
    placeholder: str
    pattern: str
    group: int = 0
    validator: object = None   # callable(value, text, span) -> bool

    def compiled(self) -> re.Pattern:
        return re.compile(self.pattern)


RULES: list[Rule] = [
    # --- секреты -----------------------------------------------------------
    Rule("github-токен", "секрет", "FILL_ME",
         r"\b(?:github_pat_[A-Za-z0-9_]{20,}|gh[pousr]_[A-Za-z0-9]{20,})\b"),
    Rule("gitlab-токен", "секрет", "FILL_ME", r"\bglpat-[A-Za-z0-9_-]{16,}\b"),
    Rule("slack-токен", "секрет", "FILL_ME", r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b"),
    Rule("openai-ключ", "секрет", "FILL_ME", r"\bsk-[A-Za-z0-9]{16,}\b"),
    Rule("aws-ключ", "секрет", "FILL_ME", r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),
    Rule("google-ключ", "секрет", "FILL_ME", r"\bAIza[0-9A-Za-z_\-]{30,}"),
    Rule("приватный-ключ", "секрет", "FILL_ME",
         r"-----BEGIN (?:[A-Z0-9 ]+ )?PRIVATE KEY-----"),
    Rule("bearer-токен", "секрет", "FILL_ME",
         r"(?i)\bBearer\s+([A-Za-z0-9._\-]{16,})", group=1),
    Rule("поле-секрет", "секрет", "FILL_ME",
         r"(?i)[\"']?(?:[A-Za-z0-9_.\-]*_)?(?:token|key|secret|password|passwd)"
         r"[\"']?\s*[:=]\s*[\"']?(?=[^\s\"',}\]]*[A-Za-z0-9])"
         r"([^\s\"',}\]]{4,})", group=1, validator="secret_value"),
    Rule("строка-подключения", "секрет", "FILL_ME",
         r"(?i)\b(?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|redis|amqps?|ftps?)"
         r"://[^\s:@/\"']+:([^\s@/\"']+)@", group=1),
    Rule("telegram-токен", "секрет", "FILL_ME",
         r"\b[0-9]{6,12}:[A-Za-z0-9_\-]{35}\b"),
    # --- личные марки ------------------------------------------------------
    Rule("путь-дома", "личное", "__USER__",
         re.escape(_HOME_PREFIX) + r"[^/\s\"']+"),
    Rule("путь-тильда", "личное", "__USER__",
         r"(?<![\w/~])~/([A-Za-z0-9_][A-Za-z0-9._\-]*)", group=1),
    Rule("почта", "личное", "__MAIL__",
         r"\b[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}\b"),
    Rule("упоминание", "личное", "__USER__",
         r"(?<![\w@.])@[A-Za-z][A-Za-z0-9_]{2,29}(?![\w.(/-])",
         validator="handle"),
    Rule("личное-имя", "личное", "__USER__",
         r"(?i)\b(?:" + _NAME_ALT + r")\b"),
    Rule("марка-проекта", "личное", "__PROJECT__",
         r"(?i)\bERMAK[-_]PENTEST\b"),
    Rule("локальный-ip", "личное", "__LOCAL_IP__",
         r"\b(?:10(?:\.\d{1,3}){3}|192\.168(?:\.\d{1,3}){2}"
         r"|172\.(?:1[6-9]|2\d|3[01])(?:\.\d{1,3}){2})\b"),
]

# Контекстное правило: длинная hex/base64-строка рядом со словом про секрет.
# Границы — по буквам и цифрам: подчёркивание не мешает слову найтись
# внутри snake_case-имени вроде api_token_value.
KEYWORD_RE = re.compile(
    r"(?i)(?<![A-Za-z0-9])(?:api[_-]?key|access[_-]?key|private[_-]?key|"
    r"auth[_-]?token|refresh[_-]?token|token|secret|password|passwd|"
    r"credentials?)(?![A-Za-z0-9])")
BLOB_RE = re.compile(
    r"(?<![A-Za-z0-9+/=_-])[A-Za-z0-9+/=_-]{32,}(?![A-Za-z0-9+/=_-])")

# --------------------------------------------------------------- находки


@dataclass
class Finding:
    file: str
    line: int
    kind: str
    label: str
    snippet: str
    start: int = 0
    end: int = 0
    priority: int = 0
    placeholder: str = "FILL_ME"


@dataclass
class Stats:
    scanned: int = 0
    skipped_big: int = 0
    skipped_binary: int = 0
    skipped_links: int = 0
    skipped_other: int = 0

    def as_dict(self) -> dict:
        return {
            "files_scanned": self.scanned,
            "skipped_too_big": self.skipped_big,
            "skipped_binary": self.skipped_binary,
            "skipped_symlinks": self.skipped_links,
            "skipped_non_text": self.skipped_other,
        }


# ------------------------------------------------------------- утилиты


def mask(value: str) -> str:
    """Маска: первые 4 и последние 2 символа, само значение не печатать."""
    value = value.strip()
    if not value:
        return ""
    if len(value) <= 6:
        return "*" * len(value)
    return value[:4] + "..." + value[-2:]


def looks_like_placeholder(value: str) -> bool:
    """Отсеять то, что секретом не является."""
    v = value.strip()
    if v in PLACEHOLDERS:
        return True
    if v.lower() in BENIGN_VALUES:
        return True
    if v.startswith("$" + "{") or v.startswith("{{") or v.startswith("<%"):
        return True
    if v.startswith("os.environ") or v.startswith("$") or v.startswith("%s"):
        return True
    if re.search(r"(?:environ|getenv|env\[)", v):
        return True
    if v.endswith(("(", "[", "{")):
        return True
    if re.fullmatch(r"[A-Z_]{3,}", v):
        return True
    return False


# Технические @-слова: CSS-директивы и ключи разметки — не упоминалки.
CSS_AT_RULES = {
    "media", "import", "charset", "font-face", "keyframes", "supports",
    "page", "namespace", "layer", "container", "property", "scope",
    "viewport", "counter-style", "font-feature-values",
}
META_WORDS = {
    "type", "class", "context", "id", "graph", "value", "language", "base",
    "vocab", "direction", "index", "item", "list", "set", "why", "does",
    "requires", "metadata", "nest", "contents", "path",
}


def looks_like_secret_value(value: str) -> bool:
    """Похоже ли значение поля на учётные данные, а не на тип или описание."""
    v = value.strip().strip("`\"'")
    if len(v) < 6:
        return False
    if any(ch in v for ch in "[]{}()<>"):
        return False                 # аннотация типа или вызов функции
    if "*" in v:
        return False                 # markdown-выделение
    if v.lower() in BENIGN_VALUES:
        return False
    if re.fullmatch(r"[v^~>=<]{0,2}\d+(\.\d+)*([-+.][\w.\-+]*)?", v):
        return False                 # версия или диапазон версий
    if not any(c.isdigit() for c in v) and re.fullmatch(
            r"[A-Za-z_$][\w$]*(\.[A-Za-z_$][\w$]*)+", v):
        return False                 # путь по свойствам кода, а не значение
    has_digit = any(c.isdigit() for c in v)
    has_upper = any(c.isupper() for c in v)
    has_sym = any((not c.isalnum()) and c != "_" for c in v)
    if not (has_digit or has_upper or has_sym):
        return False                 # обычное слово в нижнем регистре
    if len(v) >= 8:
        return True
    return has_digit


def alone_on_line(text: str, span: tuple) -> bool:
    """Стоит ли токен один на строке — так выглядит декоратор, а не упоминалка."""
    start, end = span
    line_start = text.rfind("\n", 0, start) + 1
    line_end = text.find("\n", end)
    if line_end < 0:
        line_end = len(text)
    before = text[line_start:start]
    after = text[end:line_end]
    return not before.strip() and not after.strip()


def looks_like_blob(value: str) -> bool:
    """Похоже ли длинная строка на случайный секрет, а не на идентификатор."""
    if len(value) < 32:
        return False
    if "/" in value and "=" not in value:
        return False                 # похоже на путь или URL
    if not any(c.isdigit() for c in value):
        return False                 # длинные имена без цифр — не секрет
    if not any(c.isalpha() for c in value):
        return False
    if len(set(value)) < 8:
        return False                 # однообразная мешанина
    return True


def looks_like_handle(value: str, text: str, span: tuple) -> bool:
    """Упоминание ли это юзера, а не CSS-директива или ключ разметки."""
    name = value.lstrip("@").lower()
    if name in CSS_AT_RULES or name in META_WORDS:
        return False
    start, end = span
    if start > 0 and text[start - 1] in "`\"'":
        return False                 # код, а не проза
    tail = text[end:].lstrip()
    if tail[:1] in ("(", "{"):
        return False                 # директива или вызов
    if alone_on_line(text, span):
        return False                 # одиночная строка — декоратор
    return True


VALIDATORS = {
    "secret_value": lambda value, text, span: looks_like_secret_value(value),
    "handle": lambda value, text, span: looks_like_handle(value, text, span),
}


def is_text_file(path: Path) -> bool:
    name = path.name
    if name.startswith(".env"):
        return True
    if name in TEXT_NAMES:
        return True
    return path.suffix.lower() in TEXT_SUFFIXES


def decode_text(raw: bytes) -> str | None:
    """Разобрать байты как текст; None — это бинарь."""
    if b"\x00" in raw[:BINARY_SNIFF]:
        return None
    for enc in ("utf-8", "utf-8-sig", "latin-1"):
        try:
            return raw.decode(enc)
        except UnicodeDecodeError:
            continue
    return None


def line_of(text: str, offset: int) -> int:
    return text.count("\n", 0, offset) + 1


def overlaps(a_start: int, a_end: int, b_start: int, b_end: int) -> bool:
    return a_start < b_end and b_start < a_end


def scan_text(text: str, rel: str) -> list[Finding]:
    """Найти находки в тексте, схлопнуть перекрытия."""
    found: list[Finding] = []

    for prio, rule in enumerate(RULES):
        for m in rule.compiled().finditer(text):
            if rule.group:
                if m.re.groups < rule.group:
                    continue
                span = m.span(rule.group)
                if span[0] < 0:
                    continue
                value = m.group(rule.group)
            else:
                span = m.span()
                value = m.group(0)
            if not value.strip():
                continue
            if looks_like_placeholder(value):
                continue
            if rule.validator is not None:
                check = VALIDATORS.get(rule.validator)
                if check is not None and not check(value, text, span):
                    continue
            found.append(Finding(
                file=rel, line=line_of(text, span[0]), kind=rule.kind,
                label=rule.label, snippet=mask(value),
                start=span[0], end=span[1], priority=prio,
                placeholder=rule.placeholder))

    # контекстное правило: длинная строка рядом со словом про секрет
    base = len(RULES)
    offset = 0
    for lineno, line in enumerate(text.splitlines(), start=1):
        if KEYWORD_RE.search(line):
            for m in BLOB_RE.finditer(line):
                value = m.group(0)
                if looks_like_placeholder(value):
                    continue
                if not looks_like_blob(value):
                    continue
                found.append(Finding(
                    file=rel, line=lineno, kind="секрет",
                    label="длинная-строка-секрет", snippet=mask(value),
                    start=offset + m.start(), end=offset + m.end(),
                    priority=base, placeholder="FILL_ME"))
        offset += len(line) + 1

    # схлопываем перекрытия: выигрывает более специфичное правило
    found.sort(key=lambda f: (f.priority, f.start, -(f.end - f.start)))
    kept: list[Finding] = []
    for f in found:
        if any(overlaps(f.start, f.end, k.start, k.end) for k in kept):
            continue
        kept.append(f)
    kept.sort(key=lambda f: (f.file, f.line, f.start))
    return kept


def apply_fixes(text: str, findings: list[Finding]) -> tuple[str, int]:
    """Заменить находки плейсхолдерами. Возвращает (текст, число замен)."""
    result = text
    count = 0
    for f in sorted(findings, key=lambda x: x.start, reverse=True):
        if f.end > len(result) or f.start < 0:
            continue
        result = result[:f.start] + f.placeholder + result[f.end:]
        count += 1
    return result, count


def iter_files(root: Path):
    """Обойти дерево, отдавая файлы по возрастанию пути."""
    for dirpath, dirnames, filenames in os.walk(root, topdown=True):
        dirnames[:] = sorted(
            d for d in dirnames
            if d not in SKIP_DIRS and not d.endswith(".egg-info")
        )
        for name in sorted(filenames):
            yield Path(dirpath) / name


def collect(root: Path, stats: Stats) -> list[Finding]:
    """Собрать находки по всему дереву."""
    findings: list[Finding] = []
    for path in iter_files(root):
        try:
            if path.is_symlink():
                stats.skipped_links += 1
                continue
            if not path.is_file():
                continue
            size = path.stat().st_size
        except OSError:
            stats.skipped_other += 1
            continue
        if size > MAX_FILE_SIZE:
            stats.skipped_big += 1
            continue
        if not is_text_file(path):
            stats.skipped_other += 1
            continue
        try:
            raw = path.read_bytes()
        except OSError:
            stats.skipped_other += 1
            continue
        text = decode_text(raw)
        if text is None:
            stats.skipped_binary += 1
            continue
        stats.scanned += 1
        try:
            rel = str(path.relative_to(root))
        except ValueError:
            rel = str(path)
        findings.extend(scan_text(text, rel))
    return findings


def fix_file(path: Path) -> int:
    """Починить один файл, пока в нём не останется находок."""
    try:
        raw = path.read_bytes()
        original = raw.decode("utf-8")
    except (OSError, UnicodeDecodeError):
        return 0
    text = original
    total = 0
    for _ in range(10):
        local = scan_text(text, str(path))
        if not local:
            break
        text, n = apply_fixes(text, local)
        total += n
        if n == 0:
            break
    if text != original:
        try:
            path.write_text(text, encoding="utf-8")
        except OSError:
            return 0
    return total


def fix_tree(root: Path, findings: list[Finding]) -> tuple[int, int]:
    """Починить все файлы с находками. Возвращает (замен, файлов)."""
    files = {f.file for f in findings}
    total = 0
    touched = 0
    for rel in sorted(files):
        n = fix_file(root / rel)
        if n:
            touched += 1
            total += n
    return total, touched


# ------------------------------------------------------------- вывод


def shorten(text: str, width: int) -> str:
    if len(text) <= width:
        return text
    return "..." + text[-(width - 3):]


def print_table(headers, rows, widths) -> None:
    def pad(cell: str, width: int) -> str:
        cell = cell.replace("\n", " ")
        if len(cell) > width:
            cell = shorten(cell, width)
        return cell.ljust(width)

    print(" | ".join(pad(h, widths[i]) for i, h in enumerate(headers)))
    print("-+-".join("-" * w for w in widths))
    for row in rows:
        print(" | ".join(pad(c, widths[i]) for i, c in enumerate(row)))


def print_report(findings, stats, mode, fixed=0, files_fixed=0) -> None:
    if findings:
        rows = [[f"{f.file}:{f.line}", f.kind, f.label, f.snippet]
                for f in findings]
        print_table(["файл:строка", "тип", "правило", "фрагмент"],
                    rows, [52, 8, 22, 28])
    secrets = sum(1 for f in findings if f.kind == "секрет")
    personal = len(findings) - secrets
    if mode == "fix":
        print(f"заменено {fixed} находок в {files_fixed} файлах")
    else:
        print(f"найдено {len(findings)} находок: секретов {secrets}, "
              f"личных {personal}")
    print(f"прочитано файлов: {stats.scanned}, "
          f"пропущено (крупных {stats.skipped_big}, "
          f"бинарных {stats.skipped_binary}, "
          f"симлинков {stats.skipped_links}, "
          f"не-текстовых {stats.skipped_other})")


def to_json(findings, stats, mode, root, fixed=0, files_fixed=0) -> dict:
    secrets = sum(1 for f in findings if f.kind == "секрет")
    return {
        "root": str(root),
        "mode": mode,
        "findings": [
            {
                "file": f.file,
                "line": f.line,
                "kind": f.kind,
                "rule": f.label,
                "snippet": f.snippet,
            }
            for f in findings
        ],
        "summary": {
            "findings": len(findings),
            "secrets": secrets,
            "personal": len(findings) - secrets,
            "fixed": fixed,
            "files_fixed": files_fixed,
            **stats.as_dict(),
        },
    }


# ------------------------------------------------------------- main


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="sanitize.py",
        description="Санитайзер секретов и личных марок в репозитории.",
    )
    parser.add_argument(
        "--root", type=Path, default=Path(__file__).resolve().parent.parent,
        help="корень репозитория (по умолчанию — родитель каталога скрипта)")
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--check", action="store_true",
                      help="только отчёт (по умолчанию)")
    mode.add_argument("--fix", action="store_true",
                      help="заменить находки плейсхолдерами")
    parser.add_argument("--json", action="store_true",
                        help="машинный вывод в stdout")
    return parser


def main(argv=None) -> int:
    args = build_parser().parse_args(argv)
    root = args.root.expanduser().resolve()
    if not root.is_dir():
        print(f"корень не найден: {root}", file=sys.stderr)
        return 2

    mode = "fix" if args.fix else "check"
    stats = Stats()
    findings = collect(root, stats)

    fixed = files_fixed = 0
    if mode == "fix" and findings:
        fixed, files_fixed = fix_tree(root, findings)
        # пересобираем картину после правки — должна остаться пустота
        stats = Stats()
        findings = collect(root, stats)

    if args.json:
        print(json.dumps(
            to_json(findings, stats, mode, root, fixed, files_fixed),
            ensure_ascii=False, indent=2))
    else:
        print_report(findings, stats, mode, fixed, files_fixed)

    return 1 if findings else 0


if __name__ == "__main__":
    sys.exit(main())
