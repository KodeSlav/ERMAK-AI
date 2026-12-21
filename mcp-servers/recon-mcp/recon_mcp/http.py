"""The HTTP layer: one pooled client, per-endpoint budgets, a small TTL cache.

Three decisions here matter more than they look, and all three came from
watching agent sessions fall over in practice.

**One pooled client, not a request per call.** Recon is chatty — a single
investigation fans out into dozens of calls against five hosts. Building a
fresh TLS connection each time costs more wall-clock than the queries do.

**Retry budgets per endpoint, not one policy for all.** A source that is
rate limiting wants backoff; a source that is simply broken wants to fail
fast. Retrying a known-dead endpoint four times turns one bad call into
forty seconds of an agent sitting still.

**A TTL cache on GETs.** Agents re-ask. Mid-investigation the same domain
gets queried three times from different angles, and without a cache each
repeat costs a network round trip and, on rate-limited sources, a slot in
the budget.
"""

from __future__ import annotations

import asyncio
import time
from dataclasses import dataclass
from typing import Any

import httpx

# Some public sources reject the default httpx UA outright. A browser-ish UA
# is the difference between data and a 403 on more of them than you would
# expect.
USER_AGENT = ("Mozilla/5.0 (X11; Linux x86_64; rv:128.0) "
              "Gecko/20100101 Firefox/128.0")

CACHE_MAX_ENTRIES = 256


@dataclass(slots=True)
class Budget:
    """How hard to try a given endpoint before giving up.

    `retries` is deliberately low for sources known to be flaky-by-design:
    the agent is waiting, and a slow failure is worse than a fast one because
    it eats the turn without producing anything to reason about.
    """
    timeout: float = 20.0
    retries: int = 2
    backoff: float = 1.5
    # 429 means "you were too fast", which is worth waiting out. 5xx from a
    # source that 5xxs constantly is not.
    retry_on: tuple[int, ...] = (429, 502, 503, 504)


@dataclass(slots=True)
class _CacheEntry:
    value: Any
    expires_at: float


class HttpClient:
    """Shared async client with caching and per-call retry budgets."""

    def __init__(self, *, default_timeout: float = 20.0) -> None:
        self._client: httpx.AsyncClient | None = None
        self._default_timeout = default_timeout
        self._cache: dict[str, _CacheEntry] = {}
        self._lock = asyncio.Lock()

    async def _ensure(self) -> httpx.AsyncClient:
        # Lazily built so importing the module never opens sockets — matters
        # for `--help` and for test collection.
        if self._client is None:
            async with self._lock:
                if self._client is None:
                    self._client = httpx.AsyncClient(
                        timeout=self._default_timeout,
                        follow_redirects=True,
                        headers={"User-Agent": USER_AGENT},
                        limits=httpx.Limits(max_keepalive_connections=20,
                                            max_connections=40),
                    )
        return self._client

    async def get_json(self, url: str, *, params: dict[str, Any] | None = None,
                       budget: Budget | None = None,
                       cache_ttl: float = 300.0,
                       headers: dict[str, str] | None = None) -> tuple[int, Any]:
        """GET and parse JSON. Returns (status, payload).

        Never raises on HTTP status — the caller turns the status into an
        envelope. Raising here would mean every tool needs its own try/except
        and they would all write it slightly differently.
        """
        budget = budget or Budget()
        key = _cache_key(url, params)

        cached = self._cache_get(key)
        if cached is not None and cache_ttl > 0:
            return 200, cached

        client = await self._ensure()
        attempt = 0
        last_status = 0

        while attempt <= budget.retries:
            try:
                resp = await client.get(url, params=params, headers=headers,
                                        timeout=budget.timeout)
                last_status = resp.status_code

                if resp.status_code in budget.retry_on and attempt < budget.retries:
                    await asyncio.sleep(budget.backoff * (2 ** attempt))
                    attempt += 1
                    continue

                if resp.status_code >= 400:
                    return resp.status_code, _safe_text(resp)

                payload = _parse(resp)
                if cache_ttl > 0:
                    self._cache_put(key, payload, cache_ttl)
                return resp.status_code, payload

            except (httpx.TimeoutException, httpx.TransportError) as exc:
                # A transport failure is indistinguishable from a slow source
                # at this level, so it burns budget like any other retry.
                if attempt >= budget.retries:
                    return 504, f"{type(exc).__name__}: {exc}"
                await asyncio.sleep(budget.backoff * (2 ** attempt))
                attempt += 1

        return last_status or 504, "exhausted retry budget"

    async def get_text(self, url: str, *, params: dict[str, Any] | None = None,
                       budget: Budget | None = None) -> tuple[int, str]:
        """GET raw text, for sources that answer with CSV or plain lines."""
        budget = budget or Budget()
        client = await self._ensure()
        try:
            resp = await client.get(url, params=params, timeout=budget.timeout)
            if resp.status_code >= 400:
                return resp.status_code, _safe_text(resp)
            return resp.status_code, resp.text
        except (httpx.TimeoutException, httpx.TransportError) as exc:
            return 504, f"{type(exc).__name__}: {exc}"

    async def aclose(self) -> None:
        if self._client is not None:
            await self._client.aclose()
            self._client = None

    # ─── cache ───────────────────────────────────────────────────────────

    def _cache_get(self, key: str) -> Any | None:
        entry = self._cache.get(key)
        if entry is None:
            return None
        if entry.expires_at < time.monotonic():
            self._cache.pop(key, None)
            return None
        return entry.value

    def _cache_put(self, key: str, value: Any, ttl: float) -> None:
        if len(self._cache) >= CACHE_MAX_ENTRIES:
            # Cheapest useful eviction: drop whatever is nearest to expiry.
            oldest = min(self._cache.items(), key=lambda kv: kv[1].expires_at)[0]
            self._cache.pop(oldest, None)
        self._cache[key] = _CacheEntry(value, time.monotonic() + ttl)


def _cache_key(url: str, params: dict[str, Any] | None) -> str:
    if not params:
        return url
    joined = "&".join(f"{k}={v}" for k, v in sorted(params.items()))
    return f"{url}?{joined}"


def _parse(resp: httpx.Response) -> Any:
    try:
        return resp.json()
    except ValueError:
        # Several public sources answer 200 with an HTML error page. Returning
        # the text lets the tool say something useful instead of "invalid JSON".
        return resp.text


def _safe_text(resp: httpx.Response, limit: int = 500) -> str:
    """Error bodies get quoted back to the agent, so cap them — some sources
    answer 500 with a full HTML stack trace."""
    text = resp.text or ""
    return text[:limit] + ("…" if len(text) > limit else "")


# Module-level singleton. The MCP server is one process serving one agent, so
# sharing the pool across tools is the whole point.
CLIENT = HttpClient()
