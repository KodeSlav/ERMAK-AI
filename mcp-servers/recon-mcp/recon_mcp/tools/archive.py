"""Historical URLs from the Wayback Machine CDX index.

The archive is underrated for recon: it remembers paths that were deleted,
admin panels that were briefly public, and parameter names that reveal how an
application is wired. None of it requires touching the live target.

The CDX API answers with a CSV-ish array-of-arrays, first row being headers,
and it happily returns a million rows for a large site. Hence the hard
server-side limit and the collapse parameter — asking for everything and
trimming afterwards would mean waiting for a 200 MB download first.
"""

from __future__ import annotations

from typing import Any

from ..envelope import err, ok
from ..http import CLIENT, Budget
from ..registry import tool

CDX = "https://web.archive.org/cdx/search/cdx"

# The archive is often slow but rarely wrong — wait rather than retry.
_BUDGET = Budget(timeout=40.0, retries=1, backoff=4.0)


def _rows_to_dicts(payload: Any) -> list[dict[str, Any]]:
    """CDX returns [[headers], [row], [row]…]. Anything else means the query
    matched nothing, which the API signals with an empty body rather than 404."""
    if not isinstance(payload, list) or len(payload) < 2:
        return []
    headers = payload[0]
    return [dict(zip(headers, row)) for row in payload[1:] if isinstance(row, list)]


@tool(
    "wayback_urls",
    "List distinct URLs the Wayback Machine has archived under a domain. "
    "Surfaces deleted pages, forgotten admin paths and old parameter names "
    "without sending a single request to the target. Argument is a bare "
    "domain; results cover its subpaths.",
    {
        "type": "object",
        "properties": {
            "domain": {"type": "string",
                       "description": "Domain, e.g. 'example.com'"},
            "limit": {"type": "integer",
                      "description": "Max URLs to return, 1-2000. Default 200."},
            "full": {"type": "boolean", "description": "Skip compaction"},
        },
        "required": ["domain"],
    },
)
async def wayback_urls(domain: str, limit: int = 200, full: bool = False) -> dict[str, Any]:
    limit = max(1, min(int(limit or 200), 2000))

    status, payload = await CLIENT.get_json(
        CDX,
        params={
            "url": f"{domain}/*",
            "output": "json",
            "fl": "original,timestamp,statuscode,mimetype",
            # Collapsing on urlkey is what makes this usable: without it the
            # same page appears once per crawl, hundreds of times.
            "collapse": "urlkey",
            "limit": limit,
        },
        budget=_BUDGET, cache_ttl=3600.0)

    if status >= 400:
        return err(status, f"Wayback CDX returned {status}", data=payload)

    rows = _rows_to_dicts(payload)
    if not rows:
        return ok({"domain": domain, "count": 0, "urls": []}, full=full,
                  hint="Nothing archived under this domain")

    urls = [
        {"url": r.get("original"), "last_seen": r.get("timestamp"),
         "status": r.get("statuscode"), "type": r.get("mimetype")}
        for r in rows
    ]
    return ok({"domain": domain, "count": len(urls), "urls": urls}, full=full,
              hint="Deduplicated by URL. Paths returning 200 historically but "
                   "404 now are often the interesting ones.")


@tool(
    "wayback_snapshots",
    "List archived snapshots of one specific URL over time, with timestamps "
    "and status codes. Use to see when a page changed or disappeared — for "
    "example to date when an endpoint was pulled offline.",
    {
        "type": "object",
        "properties": {
            "url": {"type": "string",
                    "description": "Full URL, e.g. 'https://example.com/login'"},
            "limit": {"type": "integer",
                      "description": "Max snapshots, 1-500. Default 50."},
            "full": {"type": "boolean", "description": "Skip compaction"},
        },
        "required": ["url"],
    },
)
async def wayback_snapshots(url: str, limit: int = 50, full: bool = False) -> dict[str, Any]:
    limit = max(1, min(int(limit or 50), 500))

    status, payload = await CLIENT.get_json(
        CDX,
        params={"url": url, "output": "json",
                "fl": "timestamp,statuscode,digest,length", "limit": limit},
        budget=_BUDGET, cache_ttl=3600.0)

    if status >= 400:
        return err(status, f"Wayback CDX returned {status}", data=payload)

    rows = _rows_to_dicts(payload)
    if not rows:
        return ok({"url": url, "count": 0, "snapshots": []}, full=full,
                  hint="This exact URL was never archived")

    snapshots = [
        {
            "timestamp": r.get("timestamp"),
            "status": r.get("statuscode"),
            # The digest is what makes this tool worth having: identical
            # digests mean the content did not change between crawls, so an
            # agent can spot the exact snapshot where something did.
            "digest": r.get("digest"),
            "length": r.get("length"),
            "replay": f"https://web.archive.org/web/{r.get('timestamp')}/{url}",
        }
        for r in rows
    ]
    return ok({"url": url, "count": len(snapshots), "snapshots": snapshots},
              full=full,
              hint="Identical digests mean unchanged content — look for the "
                   "snapshot where the digest changes.")
