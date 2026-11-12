from __future__ import annotations

import ipaddress

from deadfall.db.connection import pool


async def resolve_scope(company_id: int) -> list[dict]:
    rows = await pool().fetch(
        "SELECT * FROM company_scope WHERE company_id = $1 ORDER BY id",
        company_id,
    )
    return [dict(r) for r in rows]


async def is_in_scope(
    company_id: int,
    *,
    domain: str = "",
    ip: str = "",
) -> bool:
    entries = await resolve_scope(company_id)
    for e in entries:
        if domain and e["kind"] == "domain" and e["domain"]:
            if domain == e["domain"] or domain.endswith("." + e["domain"]):
                return True

        if ip and e["kind"] in ("ip", "cidr") and e["net"]:
            try:
                net = ipaddress.ip_network(str(e["net"]), strict=False)
                addr = ipaddress.ip_address(ip)
                if addr in net:
                    return True
            except ValueError:
                continue

        if e["kind"] in ("icp", "keyword") and e["value"]:
            needle = e["value"].lower()
            if domain and needle in domain.lower():
                return True
            if ip and needle in ip.lower():
                return True

    return False
