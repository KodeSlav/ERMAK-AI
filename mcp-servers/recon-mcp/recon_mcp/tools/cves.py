"""CVE data from NVD (NIST National Vulnerability Database).

NVD works unauthenticated, but rate-limits hard without a key: roughly five
requests per rolling 30 seconds. That shapes everything here — the budget is
patient rather than aggressive, results cache for an hour, and there is no
tool that fans out into many CVE lookups at once. An agent that burns the
rate limit gets 403s for the next half minute, which is far worse than one
slow call.

The payload is also enormous per CVE: full descriptions in a dozen languages,
every reference URL, complete CVSS vectors for multiple versions. The
extraction below keeps what drives a decision — severity, score, English
description, affected products — and drops the rest.
"""

from __future__ import annotations

from typing import Any

from ..envelope import err, ok
from ..http import CLIENT, Budget
from ..registry import tool

NVD = "https://services.nvd.nist.gov/rest/json/cves/2.0"

# Patient, not aggressive: NVD answers slowly under load and punishes retries.
_BUDGET = Budget(timeout=30.0, retries=1, backoff=6.0, retry_on=(429, 503, 504))


def _severity(metrics: dict[str, Any]) -> dict[str, Any]:
    """Pull the best available CVSS score.

    Prefers v3.1, falls back to v3.0 then v2 — an agent comparing severities
    across CVEs needs them on one scale, and mixing v2 with v3 silently is
    how you end up calling a 7.5 'more severe' than a 9.0.
    """
    for key, label in (("cvssMetricV31", "3.1"), ("cvssMetricV30", "3.0"),
                       ("cvssMetricV2", "2.0")):
        entries = metrics.get(key) or []
        if entries and isinstance(entries[0], dict):
            data = entries[0].get("cvssData", {})
            return {
                "cvss_version": label,
                "score": data.get("baseScore"),
                "severity": data.get("baseSeverity") or entries[0].get("baseSeverity"),
                "vector": data.get("vectorString"),
            }
    return {"cvss_version": None, "score": None, "severity": None, "vector": None}


def _summarise(item: dict[str, Any]) -> dict[str, Any]:
    cve = item.get("cve", item)
    descriptions = cve.get("descriptions", []) or []
    english = next((d.get("value") for d in descriptions
                    if isinstance(d, dict) and d.get("lang") == "en"), "")
    return {
        "id": cve.get("id"),
        "published": cve.get("published"),
        "modified": cve.get("lastModified"),
        "status": cve.get("vulnStatus"),
        "description": english,
        **_severity(cve.get("metrics", {}) or {}),
    }


@tool(
    "cve_lookup",
    "Look up one CVE by id and return severity, CVSS score and vector, "
    "description and dates. Argument format is the full identifier, "
    "'CVE-2021-44228'. This is the tool to reach for after host_vulns hands "
    "you ids — it tells you which of them actually matter.",
    {
        "type": "object",
        "properties": {
            "cve_id": {"type": "string",
                       "description": "Full CVE identifier, e.g. 'CVE-2021-44228'"},
            "full": {"type": "boolean",
                     "description": "Return the raw NVD record, which is large"},
        },
        "required": ["cve_id"],
    },
)
async def cve_lookup(cve_id: str, full: bool = False) -> dict[str, Any]:
    cve_id = cve_id.strip().upper()
    if not cve_id.startswith("CVE-"):
        return err(400, "expected a full CVE id, e.g. 'CVE-2021-44228'")

    status, payload = await CLIENT.get_json(NVD, params={"cveId": cve_id},
                                            budget=_BUDGET, cache_ttl=3600.0)
    if status == 403:
        return err(403, "NVD rate limit hit — wait ~30s before the next call")
    if status >= 400:
        return err(status, f"NVD returned {status}", data=payload)

    items = payload.get("vulnerabilities", []) if isinstance(payload, dict) else []
    if not items:
        return ok({"id": cve_id, "found": False}, status=404, full=full,
                  hint="No such CVE in NVD — check the identifier")

    if full:
        return ok(items[0], full=True)
    return ok(_summarise(items[0]), full=False)


@tool(
    "cve_search",
    "Search CVEs by keyword, newest first. Good for 'what is known about "
    "product X' when you have a name but no ids. Keep keywords specific — "
    "'apache' returns thousands, 'apache struts rce' returns something you "
    "can read. NVD rate-limits unauthenticated callers, so avoid running this "
    "in a tight loop.",
    {
        "type": "object",
        "properties": {
            "keyword": {"type": "string",
                        "description": "Search terms, e.g. 'log4j remote code execution'"},
            "limit": {"type": "integer",
                      "description": "Max results, 1-50. Default 10."},
            "full": {"type": "boolean", "description": "Return raw NVD records"},
        },
        "required": ["keyword"],
    },
)
async def cve_search(keyword: str, limit: int = 10, full: bool = False) -> dict[str, Any]:
    limit = max(1, min(int(limit or 10), 50))

    status, payload = await CLIENT.get_json(
        NVD,
        params={"keywordSearch": keyword, "resultsPerPage": limit},
        budget=_BUDGET, cache_ttl=3600.0)

    if status == 403:
        return err(403, "NVD rate limit hit — wait ~30s before the next call")
    if status >= 400:
        return err(status, f"NVD returned {status}", data=payload)
    if not isinstance(payload, dict):
        return err(502, "unexpected shape from NVD", data=payload)

    items = payload.get("vulnerabilities", []) or []
    if full:
        return ok({"keyword": keyword, "results": items}, full=True)

    summaries = [_summarise(item) for item in items if isinstance(item, dict)]
    # Newest first — for a keyword search, recency is almost always the axis
    # the caller cares about.
    summaries.sort(key=lambda s: s.get("published") or "", reverse=True)

    return ok(
        {"keyword": keyword,
         "total_available": payload.get("totalResults"),
         "returned": len(summaries),
         "results": summaries},
        full=False,
        hint="Sorted newest first. Pass a specific id to cve_lookup for the "
             "full record.",
    )
