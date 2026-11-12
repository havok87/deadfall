from __future__ import annotations

import ipaddress
from fnmatch import fnmatch

from deadfall.db.connection import pool


async def load_asset_intercept_rules() -> list[dict]:
    rows = await pool().fetch(
        "SELECT * FROM asset_intercept_rules WHERE enabled = TRUE ORDER BY id",
    )
    return [dict(r) for r in rows]


def matches_asset_rule(
    rule: dict,
    *,
    domain: str = "",
    ip: str = "",
    url: str = "",
) -> bool:
    mt = rule.get("kind", rule.get("match_type", ""))
    pattern = rule.get("pattern", "")

    if mt == "exact_domain":
        return domain != "" and domain == pattern
    if mt == "exact_ip":
        return ip != "" and ip == pattern
    if mt == "exact_url":
        return url != "" and url == pattern

    if mt == "fuzzy_domain":
        return domain != "" and (pattern.lower() in domain.lower() or fnmatch(domain.lower(), pattern.lower()))
    if mt == "fuzzy_ip":
        return ip != "" and (pattern in ip or fnmatch(ip, pattern))
    if mt == "fuzzy_url":
        return url != "" and (pattern in url or fnmatch(url, pattern))

    if mt == "cidr":
        if not ip:
            return False
        try:
            net = ipaddress.ip_network(pattern, strict=False)
            return ipaddress.ip_address(ip) in net
        except ValueError:
            return False

    return False


async def check_asset_intercept(
    domain: str = "",
    ip: str = "",
    url: str = "",
) -> bool:
    rules = await load_asset_intercept_rules()
    return any(
        matches_asset_rule(r, domain=domain, ip=ip, url=url) and r.get("action", "block") == "block" for r in rules
    )


async def gate_inputs(data: dict, task_id: int | None = None) -> str | None:
    import json
    import re
    from urllib.parse import urlsplit

    blocks = await load_asset_intercept_rules()
    allows = []
    if task_id:
        for row in await pool().fetch("SELECT * FROM task_intercept_rules WHERE task_id=$1 AND enabled", task_id):
            (allows if row["action"] == "allow" else blocks).append(dict(row))
    if not blocks and not allows:
        return None
    text = json.dumps(data)
    targets = []
    for url in re.findall(r'https?://[^\s"<>]+', text):
        host = urlsplit(url).hostname or ""
        try:
            ipaddress.ip_address(host)
            targets.append({"ip": host, "url": url})
        except ValueError:
            targets.append({"domain": host.lower(), "url": url})
    for value in re.findall(r"(?<![\w.])(?:[A-Za-z0-9_-]+\.)+[A-Za-z0-9_-]+", text):
        try:
            ipaddress.ip_address(value)
            targets.append({"ip": value})
        except ValueError:
            targets.append({"domain": value.lower()})
    ids = data.get("asset_ids") or ([data["asset_id"]] if data.get("asset_id") else [])
    if ids:
        for asset in await pool().fetch(
            "SELECT domain,ip,url FROM assets WHERE id=ANY($1::bigint[])", [int(i) for i in ids]
        ):
            targets.append({k: v or "" for k, v in dict(asset).items()})
    for target in targets:
        for rule in blocks:
            if matches_asset_rule(rule, **target):
                return "Blocked asset: " + rule["pattern"] + (": " + rule["note"] if rule.get("note") else "")
        if allows and not any(matches_asset_rule(rule, **target) for rule in allows):
            # A URL's extracted hostname alone must not fail an exact-URL allow.
            if "url" not in target and any(
                t.get("url")
                and (t.get("domain") == target.get("domain") or t.get("ip") == target.get("ip"))
                and any(matches_asset_rule(r, **t) for r in allows)
                for t in targets
            ):
                continue
            return "Not in the task allowed scope"
    return None
