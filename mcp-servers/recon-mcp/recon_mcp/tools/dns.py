"""DNS over HTTPS (Cloudflare, with Google as the spare).

DoH rather than a resolver library for two reasons: no system resolver state
to depend on (an agent running in a container inherits whatever /etc/resolv.conf
says, which is rarely what you want for recon), and no extra dependency.

The spare host matters more than it sounds. Cloudflare occasionally answers
SERVFAIL for records Google resolves fine — usually DNSSEC edge cases. One
retry against the other resolver turns a dead end into an answer, and costs
nothing when the first one works.
"""

from __future__ import annotations

import asyncio
from typing import Any

from ..envelope import err, ok
from ..http import CLIENT, Budget
from ..registry import string_schema, tool

CLOUDFLARE = "https://cloudflare-dns.com/dns-query"
GOOGLE = "https://dns.google/resolve"

_BUDGET = Budget(timeout=10.0, retries=1, backoff=0.5)
_JSON_DNS = {"Accept": "application/dns-json"}

# The types worth pulling by default. Deliberately not the full list: querying
# every RR type multiplies calls for records almost nobody needs.
_COMMON_TYPES = ("A", "AAAA", "CNAME", "MX", "NS", "TXT", "SOA")

# DNS response codes, so the agent gets "this name does not exist" rather than
# an unexplained empty list.
_RCODE = {
    0: "NOERROR", 1: "FORMERR", 2: "SERVFAIL", 3: "NXDOMAIN",
    5: "REFUSED",
}


def _rcode_name(rcode: Any) -> Any:
    """Map a numeric DNS rcode to its name, passing anything unexpected
    through untouched — a resolver that answers with a shape we did not plan
    for should still surface, not crash the tool."""
    return _RCODE.get(rcode, rcode) if isinstance(rcode, int) else rcode


async def _resolve(name: str, rrtype: str) -> tuple[int, Any]:
    status, payload = await CLIENT.get_json(
        CLOUDFLARE, params={"name": name, "type": rrtype},
        budget=_BUDGET, headers=_JSON_DNS, cache_ttl=300.0)

    # Fall through to Google on transport failure or SERVFAIL — see module docstring.
    if status >= 400 or (isinstance(payload, dict) and payload.get("Status") == 2):
        status, payload = await CLIENT.get_json(
            GOOGLE, params={"name": name, "type": rrtype},
            budget=_BUDGET, cache_ttl=300.0)
    return status, payload


def _answers(payload: Any) -> list[dict[str, Any]]:
    if not isinstance(payload, dict):
        return []
    return [
        {"name": a.get("name"), "type": a.get("type"), "ttl": a.get("TTL"),
         "value": a.get("data")}
        for a in payload.get("Answer", []) or [] if isinstance(a, dict)
    ]


@tool(
    "dns_lookup",
    "Resolve one DNS record type for a name. Argument `rrtype` is a standard "
    "record type ('A', 'AAAA', 'MX', 'TXT', 'NS', 'CNAME', 'SOA', 'CAA'). "
    "Use dns_records instead if you want the usual set at once — it is one "
    "call rather than six.",
    string_schema(name="Hostname to resolve, e.g. 'www.example.com'",
                  rrtype="Record type, e.g. 'A' or 'MX'"),
)
async def dns_lookup(name: str, rrtype: str, full: bool = False) -> dict[str, Any]:
    status, payload = await _resolve(name, rrtype.upper())
    if status >= 400:
        return err(status, "resolver error", data=payload)

    rcode = payload.get("Status") if isinstance(payload, dict) else None
    answers = _answers(payload)

    if rcode == 3:
        return ok({"name": name, "type": rrtype.upper(), "rcode": "NXDOMAIN",
                   "answers": []},
                  full=full, hint="Name does not exist — not a failure, just absent")

    return ok({"name": name, "type": rrtype.upper(),
               "rcode": _rcode_name(rcode), "answers": answers},
              full=full)


@tool(
    "dns_records",
    "Resolve the common record types for a name in one call: A, AAAA, CNAME, "
    "MX, NS, TXT, SOA. This is the normal starting point for a host — it "
    "answers 'does this resolve, where to, and who runs it' in a single "
    "round trip. Queries run in parallel.",
    string_schema(name="Hostname to resolve, e.g. 'example.com'"),
)
async def dns_records(name: str, full: bool = False) -> dict[str, Any]:
    # Parallel, not sequential: seven serial DoH calls is a visible pause in
    # an interactive session, and they are entirely independent.
    results = await asyncio.gather(
        *(_resolve(name, rrtype) for rrtype in _COMMON_TYPES),
        return_exceptions=True,
    )

    records: dict[str, Any] = {}
    for rrtype, result in zip(_COMMON_TYPES, results):
        if isinstance(result, BaseException):
            records[rrtype] = {"error": str(result)}
            continue
        status, payload = result
        if status >= 400:
            records[rrtype] = {"error": f"resolver returned {status}"}
            continue
        answers = _answers(payload)
        if answers:
            records[rrtype] = [a["value"] for a in answers]

    if not records:
        return ok({"name": name, "records": {}}, full=full,
                  hint="Nothing resolved — the name may not exist, or may be "
                       "internal-only")

    return ok({"name": name, "records": records}, full=full,
              hint="Feed any A/AAAA value to host_profile for open ports and "
                   "known CVEs.")


@tool(
    "dns_reverse",
    "Reverse-resolve an IPv4 address to its PTR record. Tells you what a host "
    "calls itself, which often reveals the hosting provider or an internal "
    "naming scheme. Many addresses have no PTR — that is normal, not an error.",
    string_schema(ip="IPv4 address, e.g. '93.184.216.34'"),
)
async def dns_reverse(ip: str, full: bool = False) -> dict[str, Any]:
    octets = ip.strip().split(".")
    if len(octets) != 4 or not all(o.isdigit() for o in octets):
        return err(400, "expected a plain IPv4 address, e.g. '93.184.216.34'")

    arpa = ".".join(reversed(octets)) + ".in-addr.arpa"
    status, payload = await _resolve(arpa, "PTR")
    if status >= 400:
        return err(status, "resolver error", data=payload)

    answers = [a["value"] for a in _answers(payload)]
    return ok({"ip": ip, "ptr": answers}, full=full,
              hint="" if answers else "No PTR record — common for cloud addresses")
