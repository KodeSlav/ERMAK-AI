"""Certificate Transparency (crt.sh).

CT logs are the single highest-yield free source for subdomain discovery:
every publicly trusted certificate lands in them, so anything that ever had
HTTPS is listed — including hosts that never appear in DNS bruteforce
wordlists (`jenkins-staging-old.corp.example.com` and friends).

The catch is volume. A busy domain answers with tens of thousands of rows,
most of them near-duplicates of the same handful of names. `crt_subdomains`
therefore does the deduplication server-side-ish, in-process, and returns
names rather than certificates — which is what the caller actually wanted
nine times out of ten.
"""

from __future__ import annotations

from typing import Any

from ..envelope import err, ok
from ..http import CLIENT, Budget
from ..registry import string_schema, tool

CRTSH = "https://crt.sh/"

# crt.sh is slow and gateway-errors under load — it is a community service
# running heavy SQL, and a busy domain can push it past its own timeout. Long
# per-attempt timeout with generous backoff: waiting works, hammering does not.
# Measured against large domains, the second attempt succeeds often enough to
# be worth the wait.
_BUDGET = Budget(timeout=60.0, retries=2, backoff=5.0)


@tool(
    "crt_subdomains",
    "List unique subdomains of a domain from Certificate Transparency logs. "
    "Best first move when mapping an organisation's attack surface — finds "
    "hosts that DNS bruteforce misses. Argument is a bare registrable domain "
    "('example.com', not a URL and not a subdomain). Does not verify the hosts "
    "still resolve; pair with dns_records for that.",
    string_schema(domain="Registrable domain, e.g. 'example.com'"),
)
async def crt_subdomains(domain: str, full: bool = False) -> dict[str, Any]:
    status, payload = await CLIENT.get_json(
        CRTSH, params={"q": f"%.{domain}", "output": "json"},
        budget=_BUDGET, cache_ttl=900.0)

    if status >= 400:
        return err(status, f"crt.sh returned {status}", data=payload)
    if not isinstance(payload, list):
        return err(502, "crt.sh answered with an unexpected shape", data=payload)

    names: set[str] = set()
    for row in payload:
        if not isinstance(row, dict):
            continue
        # `name_value` holds newline-separated SANs; wildcards are noise for
        # host enumeration but worth keeping as a signal of naming convention.
        for name in str(row.get("name_value", "")).splitlines():
            name = name.strip().lower()
            if name and name.endswith(domain):
                names.add(name)

    ordered = sorted(names)
    return ok(
        {"domain": domain, "count": len(ordered), "subdomains": ordered},
        full=full,
        hint=f"{len(ordered)} unique names from CT. Feed any of them to "
             f"dns_records to see which still resolve.",
    )


@tool(
    "crt_certificates",
    "Raw Certificate Transparency entries for a domain: issuer, validity "
    "window, serial and all SANs per certificate. Use when the certificates "
    "themselves matter — spotting a rogue issuer, dating when a host first "
    "appeared, or pivoting on a shared certificate. For plain subdomain "
    "discovery use crt_subdomains instead, it returns far less.",
    string_schema(domain="Domain or wildcard pattern, e.g. 'example.com'"),
)
async def crt_certificates(domain: str, full: bool = False) -> dict[str, Any]:
    status, payload = await CLIENT.get_json(
        CRTSH, params={"q": domain, "output": "json"},
        budget=_BUDGET, cache_ttl=900.0)

    if status >= 400:
        return err(status, f"crt.sh returned {status}", data=payload)
    if not isinstance(payload, list):
        return err(502, "crt.sh answered with an unexpected shape", data=payload)

    entries = [
        {
            "issuer": row.get("issuer_name"),
            "common_name": row.get("common_name"),
            "names": str(row.get("name_value", "")).splitlines(),
            "not_before": row.get("not_before"),
            "not_after": row.get("not_after"),
            "serial": row.get("serial_number"),
        }
        for row in payload if isinstance(row, dict)
    ]
    # Newest first: when an investigator asks for certificates, recent changes
    # are almost always the interesting part.
    entries.sort(key=lambda e: e.get("not_before") or "", reverse=True)

    return ok({"domain": domain, "count": len(entries), "certificates": entries},
              full=full,
              hint="Sorted newest first. Repeated issuer changes or a sudden "
                   "burst of new names is usually worth a closer look.")
