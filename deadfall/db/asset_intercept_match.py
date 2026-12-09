from __future__ import annotations

import ipaddress
from urllib.parse import urlsplit

from deadfall.db.connection import pool

_KINDS = frozenset(
    {
        "exact_domain",
        "exact_ip",
        "exact_url",
        "fuzzy_domain",
        "fuzzy_ip",
        "fuzzy_url",
        "cidr",
        "domain_suffix",
    }
)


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
    pattern = rule.get("pattern", "").strip()
    if not pattern or rule.get("enabled") is False:
        return False

    if mt == "exact_domain":
        return domain.strip() != "" and domain.strip().lower() == pattern.lower()
    if mt == "exact_ip":
        return ip.strip() != "" and ip.strip() == pattern
    if mt == "exact_url":
        return url.strip() != "" and url.strip() == pattern

    if mt == "fuzzy_domain":
        return domain != "" and pattern.lower() in domain.lower()
    if mt == "fuzzy_ip":
        return ip != "" and pattern in ip
    if mt == "fuzzy_url":
        return url != "" and pattern.lower() in url.lower()

    if mt == "domain_suffix":
        p = pattern.strip().lower().lstrip("*").strip(".")
        if not p or "*" in p or ".." in p:
            return False
        host = domain.strip().lower().rstrip(".")
        if not host and url:
            host = (urlsplit(url.strip()).hostname or "").lower().rstrip(".")
        if not host:
            return False
        return host == p or host.endswith("." + p)

    if mt == "cidr":
        if not ip:
            return False
        try:
            net = ipaddress.ip_network(pattern, strict=False)
            return ipaddress.ip_address(ip.strip()) in net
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
    # Structured assets are evaluated as one candidate set below: an allow on
    # any declared identity admits the asset, while any block still wins.
    # Re-scanning their JSON as independent targets would undo that decision.
    textual = (
        {}
        if data.get("type")
        else {key: value for key, value in data.items() if key not in ("assets", "asset_ids", "asset_id")}
    )
    text = json.dumps(textual)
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
            "SELECT domain,root_domain,bound_domains,ip,url FROM assets WHERE id=ANY($1::bigint[])",
            [int(i) for i in ids],
        ):
            allowed, reason = evaluate_gate(blocks, allows, dict(asset))
            if not allowed:
                return reason
    supplied = data.get("assets") or ([data] if data.get("type") else [])
    if isinstance(supplied, list):
        for asset in supplied:
            if isinstance(asset, dict):
                allowed, reason = evaluate_gate(blocks, allows, asset)
                if not allowed:
                    return reason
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


def candidates(asset):
    domains = [asset.get("domain"), asset.get("root_domain"), *(asset.get("bound_domains") or [])]
    ips = [asset.get("ip")]
    url = asset.get("url") or ""
    if url:
        host = urlsplit(url).hostname
        if host:
            try:
                ipaddress.ip_address(host)
                ips.append(host)
            except ValueError:
                domains.append(host)
    return (
        [{"domain": d.strip(), "url": url} for d in domains if isinstance(d, str) and d.strip()]
        + [{"ip": i.strip(), "url": url} for i in ips if isinstance(i, str) and i.strip()]
        + ([{"url": url.strip()}] if url.strip() else [])
    )


def evaluate_gate(blocks, allows, asset):
    options = candidates(asset)
    for rule in blocks:
        if any(matches_asset_rule(rule, **c) for c in options):
            return False, "Blocked asset: " + rule.get("pattern", "")
    active = [r for r in allows if r.get("enabled") is not False]
    if active and not any(matches_asset_rule(r, **c) for r in active for c in options):
        return False, "Not in the task allowed scope"
    return True, ""
