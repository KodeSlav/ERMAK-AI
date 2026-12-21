"""Registration data over RDAP.

RDAP is the structured replacement for WHOIS: JSON instead of free-form text
that differs per registry, and no scraping. `rdap.org` bootstraps to the right
authoritative server for the domain or IP, which saves maintaining a map of
which TLD lives where.

What you get back is heavily redacted post-GDPR — registrant names and emails
are usually gone. The parts that survive are still useful: creation date
(a domain registered three days ago behaves differently than one from 2003),
registrar, nameservers and status flags like clientTransferProhibited.
"""

from __future__ import annotations

from typing import Any

from ..envelope import err, ok
from ..http import CLIENT, Budget
from ..registry import string_schema, tool

RDAP = "https://rdap.org"

_BUDGET = Budget(timeout=20.0, retries=1, backoff=2.0)


def _events(payload: dict[str, Any]) -> dict[str, Any]:
    """Flatten RDAP's event list into plain dates.

    The raw form is a list of {eventAction, eventDate} objects, which forces
    the agent to scan a list to answer 'when was this registered'.
    """
    out: dict[str, Any] = {}
    for event in payload.get("events", []) or []:
        if isinstance(event, dict) and event.get("eventAction"):
            out[str(event["eventAction"]).replace(" ", "_")] = event.get("eventDate")
    return out


def _nameservers(payload: dict[str, Any]) -> list[str]:
    return [
        str(ns["ldhName"]) for ns in payload.get("nameservers", []) or []
        if isinstance(ns, dict) and ns.get("ldhName")
    ]


@tool(
    "rdap_domain",
    "Registration data for a domain over RDAP (the structured successor to "
    "WHOIS): creation and expiry dates, registrar, nameservers and status "
    "flags. Registrant identity is normally redacted under GDPR — do not "
    "expect names or emails. A very recent creation date is itself a signal.",
    string_schema(domain="Registrable domain, e.g. 'example.com'"),
)
async def rdap_domain(domain: str, full: bool = False) -> dict[str, Any]:
    status, payload = await CLIENT.get_json(f"{RDAP}/domain/{domain.strip().lower()}",
                                            budget=_BUDGET, cache_ttl=3600.0)

    if status == 404:
        return ok({"domain": domain, "registered": False}, status=404, full=full,
                  hint="Not registered, or the TLD's registry does not serve RDAP")
    if status >= 400:
        return err(status, f"RDAP returned {status}", data=payload)
    if not isinstance(payload, dict):
        return err(502, "unexpected shape from RDAP", data=payload)

    if full:
        return ok(payload, full=True)

    return ok(
        {
            "domain": payload.get("ldhName", domain),
            "registered": True,
            "handle": payload.get("handle"),
            "status": payload.get("status", []),
            "nameservers": _nameservers(payload),
            "events": _events(payload),
        },
        full=False,
        hint="Pass full=true for contacts and raw RDAP structure.",
    )


@tool(
    "rdap_ip",
    "Registration data for an IP address: which organisation holds the "
    "netblock, its range, country and allocation type. Answers 'whose "
    "infrastructure is this' — cloud provider, hosting reseller, or the "
    "organisation's own allocation.",
    string_schema(ip="IPv4 or IPv6 address, e.g. '8.8.8.8'"),
)
async def rdap_ip(ip: str, full: bool = False) -> dict[str, Any]:
    status, payload = await CLIENT.get_json(f"{RDAP}/ip/{ip.strip()}",
                                            budget=_BUDGET, cache_ttl=3600.0)

    if status == 404:
        return ok({"ip": ip, "found": False}, status=404, full=full,
                  hint="No RDAP record — unusual for a routable address")
    if status >= 400:
        return err(status, f"RDAP returned {status}", data=payload)
    if not isinstance(payload, dict):
        return err(502, "unexpected shape from RDAP", data=payload)

    if full:
        return ok(payload, full=True)

    return ok(
        {
            "ip": ip,
            "handle": payload.get("handle"),
            "name": payload.get("name"),
            "range": f"{payload.get('startAddress')} – {payload.get('endAddress')}",
            "type": payload.get("type"),
            "country": payload.get("country"),
            "events": _events(payload),
        },
        full=False,
    )
