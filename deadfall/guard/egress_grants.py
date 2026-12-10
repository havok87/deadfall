"""Operator-owned egress allowlist matching, company-scope freezing, and decision audit (PARITY-038/040)."""

from __future__ import annotations

import ipaddress
import json
from typing import Any
from urllib.parse import urlsplit

VALID_GRANT_KINDS = frozenset({"domain", "domain_suffix", "ip", "cidr", "company"})
VALID_GRANT_STATUSES = frozenset({"pending", "approved", "denied", "revoked"})


def normalize_grant_value(kind: str, raw: str) -> str:
    k = str(kind or "").strip().lower()
    if k not in VALID_GRANT_KINDS:
        raise ValueError(f"unsupported egress grant kind: {kind!r}")
    val = str(raw or "").strip()
    if not val:
        raise ValueError("egress grant value is required")
    if k == "company":
        if not val.isdecimal() or int(val) <= 0:
            raise ValueError("company grant value must be a positive company ID")
        return str(int(val))
    if k == "ip":
        return str(ipaddress.ip_address(val))
    if k == "cidr":
        return str(ipaddress.ip_network(val, strict=False))
    # domain or domain_suffix
    if "://" in val:
        parsed = urlsplit(val)
        val = parsed.hostname or ""
    val = val.strip().lower().rstrip(".")
    if val.startswith("*."):
        val = val[2:]
    val = val.lstrip(".")
    if not val or any(c.isspace() or c in "/\\@" for c in val):
        raise ValueError(f"invalid domain value: {raw!r}")
    return val


def classify_target_entry(raw: str) -> tuple[str, str]:
    """Infer (kind, normalized_value) for an agent-requested network target."""
    text = str(raw or "").strip()
    if not text:
        raise ValueError("target cannot be empty")
    if "://" in text:
        parsed = urlsplit(text)
        host = parsed.hostname or ""
        if not host:
            raise ValueError(f"invalid URL target: {raw!r}")
        text = host
    if "/" in text:
        try:
            net = ipaddress.ip_network(text, strict=False)
            return "cidr", str(net)
        except ValueError:
            pass
    try:
        addr = ipaddress.ip_address(text)
        return "ip", str(addr)
    except ValueError:
        pass
    if text.startswith("*."):
        return "domain_suffix", normalize_grant_value("domain_suffix", text)
    return "domain", normalize_grant_value("domain", text)


def _match_entry(kind: str, value: str, *, host: str = "", ip: str = "") -> bool:
    norm_host = (host or "").strip().lower().rstrip(".")
    if kind == "domain":
        return bool(norm_host and norm_host == value.lower())
    if kind == "domain_suffix":
        v = value.lower().lstrip(".")
        return bool(norm_host and (norm_host == v or norm_host.endswith("." + v)))
    if kind == "ip":
        if not ip:
            return False
        try:
            return ipaddress.ip_address(ip) == ipaddress.ip_address(value)
        except ValueError:
            return False
    if kind == "cidr":
        if not ip:
            return False
        try:
            return ipaddress.ip_address(ip) in ipaddress.ip_network(value, strict=False)
        except ValueError:
            return False
    return False


def is_target_granted(grants: list[dict[str, Any]], *, host: str = "", ip: str = "") -> dict[str, Any] | None:
    """Return the first approved operator grant matching (host, ip), or None.

    Company grants match ONLY against their frozen snapshot (`frozen_entries`) captured
    at approval time, so later company-scope edits never silently widen egress.
    """
    for grant in grants:
        if str(grant.get("status") or "") != "approved":
            continue
        kind = str(grant.get("kind") or "")
        value = str(grant.get("value") or "")
        if kind == "company":
            frozen = grant.get("frozen_entries") or []
            if isinstance(frozen, str):
                try:
                    frozen = json.loads(frozen)
                except json.JSONDecodeError:
                    frozen = []
            for entry in frozen:
                if not isinstance(entry, dict):
                    continue
                if _match_entry(str(entry.get("kind") or ""), str(entry.get("value") or ""), host=host, ip=ip):
                    return grant
        else:
            if _match_entry(kind, value, host=host, ip=ip):
                return grant
    return None


def compute_unapproved_scope(
    coverage_scope: list[dict[str, Any]],
    approved_grants: list[dict[str, Any]],
) -> list[dict[str, Any]]:
    """Return coverage-only task_scope items not yet covered by any approved egress grant."""
    unapproved: list[dict[str, Any]] = []
    for item in coverage_scope:
        kind = str(item.get("kind") or "")
        if kind in ("root_domain", "subdomain"):
            dom = str(item.get("domain") or "").strip().lower()
            if dom and not is_target_granted(approved_grants, host=dom):
                unapproved.append({"kind": kind, "value": dom, "source": item.get("source", "")})
        elif kind == "ip":
            val = str(item.get("value") or item.get("net") or "").strip()
            if val and not is_target_granted(approved_grants, ip=val.split("/")[0]):
                unapproved.append({"kind": "ip", "value": val, "source": item.get("source", "")})
        elif kind == "cidr":
            net = str(item.get("net") or item.get("value") or "").strip()
            if net:
                first_ip = str(ipaddress.ip_network(net, strict=False).network_address)
                if not is_target_granted(approved_grants, ip=first_ip):
                    unapproved.append({"kind": "cidr", "value": net, "source": item.get("source", "")})
    return unapproved


async def snapshot_company_scope(conn, company_id: int) -> list[dict[str, str]]:
    """Freeze a company's current domain/ip/cidr scope entries at grant approval time."""
    rows = await conn.fetch(
        "SELECT kind, domain, net, value FROM company_scope WHERE company_id = $1 ORDER BY id",
        company_id,
    )
    frozen: list[dict[str, str]] = []
    for r in rows:
        k = str(r["kind"] or "")
        if k == "domain" and r["domain"]:
            frozen.append({"kind": "domain_suffix", "value": str(r["domain"]).strip().lower()})
        elif k == "ip" and (r["value"] or r["net"]):
            frozen.append({"kind": "ip", "value": str(r["value"] or r["net"]).split("/")[0].strip()})
        elif k == "cidr" and (r["net"] or r["value"]):
            frozen.append({"kind": "cidr", "value": str(r["net"] or r["value"]).strip()})
    return frozen


async def record_egress_decision(
    task_id: int,
    *,
    host: str = "",
    port: int = 0,
    ip: str = "",
    decision: str = "allow",
    reason: str = "",
    source: str = "egress",
) -> None:
    from deadfall.db.connection import pool

    norm_dec = decision if decision in ("allow", "deny", "pending") else "deny"
    await pool().execute(
        "INSERT INTO task_egress_decisions(task_id, host, port, ip, decision, reason, source) "
        "VALUES($1, $2, $3, $4, $5, $6, $7)",
        task_id,
        str(host)[:255],
        int(port or 0),
        str(ip)[:64],
        norm_dec,
        str(reason)[:500],
        str(source)[:64],
    )
