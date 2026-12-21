"""Host exposure via Shodan InternetDB.

InternetDB is Shodan's free, unauthenticated endpoint: given an IP it returns
open ports, hostnames, tags and the CVEs Shodan believes apply. It is the
fastest way to answer "what is exposed here" without scanning anything
yourself — which matters, because scanning a host you do not own is a
different conversation legally.

Caveat worth passing to the caller: the data is from Shodan's last crawl, not
live. A port listed here may be closed now, and a port missing here may have
opened yesterday. It is a lead, not a finding.
"""

from __future__ import annotations

from typing import Any

from ..envelope import err, ok
from ..http import CLIENT, Budget
from ..registry import string_schema, tool

INTERNETDB = "https://internetdb.shodan.io"

_BUDGET = Budget(timeout=15.0, retries=2, backoff=1.0)


async def _fetch(ip: str) -> tuple[int, Any]:
    return await CLIENT.get_json(f"{INTERNETDB}/{ip}", budget=_BUDGET,
                                 cache_ttl=1800.0)


@tool(
    "host_profile",
    "Everything Shodan knows about an IPv4 address in one call: open ports, "
    "hostnames, tags and CVEs. The normal follow-up once DNS gives you an "
    "address. Data comes from Shodan's last crawl, so treat it as a lead to "
    "verify, not a live scan result.",
    string_schema(ip="IPv4 address, e.g. '1.1.1.1'"),
)
async def host_profile(ip: str, full: bool = False) -> dict[str, Any]:
    status, payload = await _fetch(ip)

    if status == 404:
        return ok({"ip": ip, "known": False}, status=404, full=full,
                  hint="Shodan has never crawled this address — usually means "
                       "nothing is publicly exposed on it")
    if status >= 400:
        return err(status, f"InternetDB returned {status}", data=payload)
    if not isinstance(payload, dict):
        return err(502, "unexpected shape from InternetDB", data=payload)

    return ok(
        {
            "ip": ip,
            "known": True,
            "ports": payload.get("ports", []),
            "hostnames": payload.get("hostnames", []),
            "tags": payload.get("tags", []),
            "cves": payload.get("vulns", []),
            "cpes": payload.get("cpes", []),
        },
        full=full,
        hint="Pass any CVE id to cve_lookup for severity and description.",
    )


@tool(
    "host_ports",
    "Open ports Shodan last observed on an IPv4 address, without the rest of "
    "the profile. Use when you only need the port list — for example when "
    "checking a range of addresses and the CVE data would be noise.",
    string_schema(ip="IPv4 address, e.g. '1.1.1.1'"),
)
async def host_ports(ip: str, full: bool = False) -> dict[str, Any]:
    status, payload = await _fetch(ip)
    if status == 404:
        return ok({"ip": ip, "ports": []}, status=404, full=full,
                  hint="Not in Shodan's index")
    if status >= 400:
        return err(status, f"InternetDB returned {status}", data=payload)

    ports = payload.get("ports", []) if isinstance(payload, dict) else []
    return ok({"ip": ip, "ports": ports, "count": len(ports)}, full=full)


@tool(
    "host_vulns",
    "CVEs Shodan associates with an IPv4 address, based on the service "
    "banners it saw. These are inferred from version strings, so false "
    "positives are common — a backported patch keeps the banner but fixes the "
    "bug. Always confirm before reporting anything as vulnerable.",
    string_schema(ip="IPv4 address, e.g. '1.1.1.1'"),
)
async def host_vulns(ip: str, full: bool = False) -> dict[str, Any]:
    status, payload = await _fetch(ip)
    if status == 404:
        return ok({"ip": ip, "cves": []}, status=404, full=full,
                  hint="Not in Shodan's index")
    if status >= 400:
        return err(status, f"InternetDB returned {status}", data=payload)

    vulns = payload.get("vulns", []) if isinstance(payload, dict) else []
    return ok({"ip": ip, "cves": vulns, "count": len(vulns),
               "cpes": payload.get("cpes", []) if isinstance(payload, dict) else []},
              full=full,
              hint="Banner-inferred, not verified. Backported patches produce "
                   "false positives here routinely.")
