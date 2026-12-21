"""Composite tools — the ones that save an agent a dozen round trips.

A first pass over a domain is always the same sequence: certificate
transparency for names, DNS for which of them resolve, then host lookups on
the addresses. Done tool-by-tool that is fifteen-plus calls, each with the
model reading a result and deciding the obvious next step. The reasoning adds
nothing; the latency and tokens are real.

`recon_domain` runs that sequence in-process with the fan-out parallelised,
and returns one assembled picture. The per-source tools stay available for
when the agent wants to drill somewhere specific — this is the fast path, not
a replacement.

The cap on how many hosts get resolved is the important detail. A domain with
four thousand subdomains would otherwise mean four thousand DNS queries and a
payload nobody can read. The tool takes the first N, says so in `hint`, and
lets the caller ask for more deliberately.
"""

from __future__ import annotations

import asyncio
from typing import Any

from ..envelope import err, ok
from ..registry import tool
from . import certs, dns, hosts

# Chosen so a full run finishes in a few seconds on a typical domain. Past
# this the wait stops feeling interactive.
DEFAULT_HOST_LIMIT = 15
MAX_HOST_LIMIT = 60


@tool(
    "recon_domain",
    "One-shot first pass over a domain: pulls subdomains from Certificate "
    "Transparency, resolves the most promising ones, then profiles the "
    "addresses found (open ports, CVEs, PTR). Replaces roughly fifteen "
    "individual calls. Start here when handed a new domain, then use the "
    "specific tools to drill into whatever looks interesting.",
    {
        "type": "object",
        "properties": {
            "domain": {"type": "string",
                       "description": "Registrable domain, e.g. 'example.com'"},
            "host_limit": {
                "type": "integer",
                "description": f"How many subdomains to resolve, 1-{MAX_HOST_LIMIT}. "
                               f"Default {DEFAULT_HOST_LIMIT}.",
            },
            "full": {"type": "boolean", "description": "Skip compaction"},
        },
        "required": ["domain"],
    },
)
async def recon_domain(domain: str, host_limit: int = DEFAULT_HOST_LIMIT,
                       full: bool = False) -> dict[str, Any]:
    host_limit = max(1, min(int(host_limit or DEFAULT_HOST_LIMIT), MAX_HOST_LIMIT))

    ct = await certs.crt_subdomains(domain, full=True)
    subdomains: list[str] = []
    if ct.get("ok"):
        subdomains = list(ct["data"].get("subdomains", []))
    else:
        # Never report a dead source as an empty result. crt.sh 502s under load
        # regularly, and "0 subdomains found" reads as "this domain has none" —
        # the caller would draw exactly the wrong conclusion and not re-run.
        return err(
            ct.get("status", 502),
            "Certificate Transparency lookup failed, so there is nothing to "
            "resolve from. This is an upstream outage, NOT an empty result — "
            "crt.sh gateway-errors under load. Retry in a moment, or call "
            "dns_records directly if you already have hostnames.",
            data={"domain": domain, "ct_error": ct.get("hint")},
        )

    # Wildcards cannot be resolved and shorter names tend to be the real
    # infrastructure — deep names are usually per-tenant noise.
    candidates = sorted(
        (s for s in subdomains if not s.startswith("*")),
        key=lambda s: (s.count("."), len(s)),
    )[:host_limit]

    resolved = await asyncio.gather(
        *(dns.dns_records(name, full=True) for name in candidates),
        return_exceptions=True,
    )

    live: dict[str, list[str]] = {}
    addresses: set[str] = set()
    for name, result in zip(candidates, resolved):
        if isinstance(result, BaseException) or not result.get("ok"):
            continue
        records = result["data"].get("records", {})
        ips = list(records.get("A", []))
        if ips:
            live[name] = ips
            addresses.update(ips)

    # Host profiles are the slowest leg, so they run together too.
    profiles_raw = await asyncio.gather(
        *(hosts.host_profile(ip, full=True) for ip in sorted(addresses)),
        return_exceptions=True,
    )

    exposure = {}
    for ip, result in zip(sorted(addresses), profiles_raw):
        if isinstance(result, BaseException) or not result.get("ok"):
            continue
        data = result["data"]
        if data.get("known"):
            exposure[ip] = {
                "ports": data.get("ports", []),
                "cves": data.get("cves", []),
                "tags": data.get("tags", []),
            }

    skipped = max(0, len(subdomains) - len(candidates))
    return ok(
        {
            "domain": domain,
            "subdomains_found": len(subdomains),
            "subdomains_resolved": len(live),
            "live_hosts": live,
            "addresses": sorted(addresses),
            "exposure": exposure,
        },
        full=full,
        hint=(f"Resolved {len(candidates)} of {len(subdomains)} names"
              + (f"; {skipped} not checked — raise host_limit to go deeper. "
                 if skipped else ". ")
              + "Addresses with CVEs listed are banner-inferred; verify before "
                "treating any as a finding."),
    )
