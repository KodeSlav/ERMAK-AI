"""One response shape for every tool, plus the compaction that keeps it small.

Two problems show up the moment an MCP server grows past a handful of tools.

First, shape drift: every tool invents its own result format, and the agent
burns tokens rediscovering structure on each call. So everything here returns
the same envelope, always, including on failure:

    {"ok": bool, "status": int, "data": ..., "pivots": {...},
     "truncated": bool, "hint": "..."}

Second, payload size. Recon endpoints answer with hundreds of KB — a
certificate-transparency query on a busy domain runs to tens of thousands of
rows. Handing that to a model verbatim ends the session. `compact()` trims
lists and strings to a budget by default and sets `truncated`, and every tool
accepts `full=True` when the caller genuinely wants everything.

`pivots` is the piece that saves the most round trips: it harvests the
identifiers worth querying next (hostnames, IPs, emails, URLs) out of whatever
came back, so the agent chains the next hop without parsing prose.
"""

from __future__ import annotations

import re
from typing import Any

# Budgets are deliberately small. The agent can always ask for `full`, but it
# cannot un-blow its context window after a 200k-token reply.
DEFAULT_MAX_ITEMS = 25
DEFAULT_MAX_CHARS = 6000

_EMAIL_RE = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")
_URL_RE = re.compile(r"https?://[^\s\"'<>\\]+")
_IPV4_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
_HOST_RE = re.compile(r"\b(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,}\b")

# Status codes an agent will meet often enough that a bare number wastes a turn.
_STATUS_HINTS = {
    400: "Malformed query — check the argument format before retrying",
    403: "Forbidden — the upstream source is refusing this client or query",
    404: "Nothing found for that identifier (not an error, just empty)",
    429: "Rate limited upstream — back off, do not hammer",
    500: "Upstream is broken, not your query — retrying rarely helps",
    502: "Upstream gateway error — usually transient, one retry is reasonable",
    504: "Upstream timed out — narrow the query or try again later",
}


def ok(data: Any, *, status: int = 200, full: bool = False,
       max_items: int = DEFAULT_MAX_ITEMS,
       max_chars: int = DEFAULT_MAX_CHARS,
       hint: str = "") -> dict[str, Any]:
    """Build a success envelope, compacting `data` unless `full` is set."""
    payload, truncated = (data, False) if full else compact(
        data, max_items=max_items, max_chars=max_chars)
    return {
        "ok": True,
        "status": status,
        "data": payload,
        "pivots": harvest_pivots(data),
        "truncated": truncated,
        "hint": hint or ("Pass full=true for the untrimmed payload"
                         if truncated else ""),
    }


def err(status: int, message: str, *, data: Any = None) -> dict[str, Any]:
    """Build a failure envelope.

    Failures keep the same shape on purpose: a tool that returns a bare string
    on error forces the agent to branch on type before it can read anything.
    """
    return {
        "ok": False,
        "status": status,
        "data": data,
        "pivots": {},
        "truncated": False,
        "hint": _STATUS_HINTS.get(status, message),
    }


def compact(value: Any, *, max_items: int = DEFAULT_MAX_ITEMS,
            max_chars: int = DEFAULT_MAX_CHARS) -> tuple[Any, bool]:
    """Trim `value` to the budget. Returns (trimmed, was_truncated).

    Recurses through dicts and lists so a long string buried three levels down
    still gets cut — that is where the bulk usually hides (raw certificate
    bodies, banner blobs, full HTTP responses).
    """
    truncated = False

    if isinstance(value, str):
        if len(value) > max_chars:
            return value[:max_chars] + f"… [+{len(value) - max_chars} chars]", True
        return value, False

    if isinstance(value, list):
        out = []
        if len(value) > max_items:
            truncated = True
            head = value[:max_items]
        else:
            head = value
        for item in head:
            trimmed, hit = compact(item, max_items=max_items, max_chars=max_chars)
            truncated = truncated or hit
            out.append(trimmed)
        if len(value) > max_items:
            out.append(f"… [+{len(value) - max_items} more items, pass full=true]")
        return out, truncated

    if isinstance(value, dict):
        out = {}
        for key, item in value.items():
            trimmed, hit = compact(item, max_items=max_items, max_chars=max_chars)
            truncated = truncated or hit
            out[key] = trimmed
        return out, truncated

    return value, False


def harvest_pivots(value: Any, *, limit: int = 40) -> dict[str, list[str]]:
    """Pull the identifiers worth querying next out of an arbitrary payload.

    Runs over the serialised form rather than walking the structure, because
    the interesting strings live in unpredictable places — a hostname shows up
    in a certificate subject, a redirect target and a log line, and none of
    those share a key name.
    """
    import json

    try:
        blob = value if isinstance(value, str) else json.dumps(value, default=str)
    except (TypeError, ValueError):
        blob = str(value)

    found = {
        "hosts": _dedupe(_HOST_RE.findall(blob), limit),
        "ips": _dedupe(_IPV4_RE.findall(blob), limit),
        "emails": _dedupe(_EMAIL_RE.findall(blob), limit),
        "urls": _dedupe(_URL_RE.findall(blob), limit),
    }
    # An empty key is noise in the agent's context — drop it.
    return {k: v for k, v in found.items() if v}


def _dedupe(items: list[str], limit: int) -> list[str]:
    """Order-preserving dedupe. Order matters: the first hit is usually the
    subject of the query, and the agent reads top-down."""
    seen: set[str] = set()
    out: list[str] = []
    for item in items:
        low = item.lower()
        if low not in seen:
            seen.add(low)
            out.append(item)
            if len(out) >= limit:
                break
    return out
