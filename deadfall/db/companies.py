from __future__ import annotations

import ipaddress
import re
import logging
from deadfall.db.asset_normalize import scope_host

from deadfall.db.connection import pool
from deadfall.db.records import get, insert, update


async def get_company(company_id):
    return await get("companies", company_id)


async def list_companies(*, limit=500, offset=0, name=None):
    result = [
        dict(r)
        for r in await pool().fetch(
            """SELECT c.*,(SELECT count(*) FROM assets a WHERE a.company_id=c.id) AS asset_count
            FROM companies c WHERE ($1::text IS NULL OR c.name ILIKE $1) ORDER BY c.id LIMIT $2 OFFSET $3""",
            "%" + name + "%" if name else None,
            limit,
            offset,
        )
    ]
    by_id = {r["id"]: r for r in result}
    for row in result:
        row["scope"] = []
    if by_id:
        for scope in await pool().fetch(
            "SELECT *,net::text AS net FROM company_scope WHERE company_id=ANY($1::bigint[]) ORDER BY id",
            list(by_id),
        ):
            by_id[scope["company_id"]]["scope"].append(dict(scope))
    return result


async def create_company(*, name, description="", logo=None):
    name = " ".join(name.split())
    if not name:
        raise ValueError("company name required")
    async with pool().acquire() as conn, conn.transaction():
        await conn.execute("SELECT pg_advisory_xact_lock(7337741003)")
        if await conn.fetchval(
            "SELECT id FROM companies WHERE lower(regexp_replace(trim(name),'[[:space:]]+',' ','g'))=$1", name.lower()
        ):
            raise ValueError("company name already exists")
        return await insert(
            "companies",
            {"name": name, "nkey": name.lower(), "logo": logo if logo is not None else description},
            connection=conn,
        )


async def update_company(company_id, **fields):
    if "description" in fields:
        fields["logo"] = fields.pop("description")
    if "name" in fields:
        fields["name"] = " ".join(fields["name"].split())
        if not fields["name"]:
            raise ValueError("company name required")
        fields["nkey"] = fields["name"].lower()
    async with pool().acquire() as conn, conn.transaction():
        await conn.execute("SELECT pg_advisory_xact_lock(7337741003)")
        if "name" in fields and await conn.fetchval(
            "SELECT id FROM companies WHERE id<>$1 AND lower(regexp_replace(trim(name),'[[:space:]]+',' ','g'))=$2",
            company_id,
            fields["nkey"],
        ):
            raise ValueError("company name already exists")
        return await update("companies", company_id, fields, connection=conn)


async def delete_company(company_id):
    async with pool().acquire() as conn, conn.transaction():
        await conn.execute("SELECT pg_advisory_xact_lock(7337741003)")
        status = await conn.execute("DELETE FROM companies WHERE id=$1", company_id)
        await reattribute(conn)
        return status != "DELETE 0"


def normalize_icp(value):
    return "".join(value.lower().split())


def normalize_scope(item):
    raw = item if isinstance(item, str) else item.get("value") or item.get("domain") or item.get("net") or ""
    kind = "" if isinstance(item, str) else item.get("kind", "").strip().lower()
    if not isinstance(raw, str) or not raw.strip() or len(raw) > 1024:
        raise ValueError("empty or oversized scope value (max 1024 characters)")
    value = raw.strip()
    if kind in ("icp", "keyword"):
        return {"kind": kind, "value": normalize_icp(value) if kind == "icp" else " ".join(value.lower().split())}
    if kind not in ("", "domain", "ip", "cidr"):
        raise ValueError("unsupported scope kind")
    try:
        net = ipaddress.ip_network(value, strict=False)
        detected = "cidr" if "/" in value else "ip"
    except ValueError:
        net = None
        detected = ""
    if net:
        if net.prefixlen < (16 if net.version == 4 else 32):
            raise ValueError("network too broad")
        if kind and kind != detected:
            raise ValueError("scope kind does not match input")
        return {"kind": detected, "net": net}
    looks_ip = bool(re.fullmatch(r"[0-9.]+", value)) or (
        value.count(":") >= 2 and re.match(r"^(?:[0-9a-fA-F]{1,4}:|::)", value)
    )
    if looks_ip or (("/" in value) and re.fullmatch(r"[0-9.:a-fA-F]+", value.rsplit("/", 1)[0])):
        raise ValueError("invalid IP or CIDR")
    if kind in ("ip", "cidr"):
        raise ValueError("invalid IP or CIDR")
    if kind == "domain" or "://" in value or ("." in value and not any(c.isspace() for c in value)):
        host = scope_host(value)
        try:
            net = ipaddress.ip_network(host, strict=False)
        except ValueError:
            return {"kind": "domain", "domain": host}
        if kind == "domain":
            raise ValueError("scope kind does not match input")
        return {"kind": "ip", "net": net}
    return (
        {"kind": "icp", "value": normalize_icp(value)}
        if not any(c in value for c in ".．。") and ("icp" in value.lower() or "filing" in value.lower())
        else {"kind": "keyword", "value": " ".join(value.lower().split())}
    )


async def write_scope(conn, company_id, items, reason="", reset=False):
    if not isinstance(items, list):
        raise ValueError("scope must be an array")
    for item in items:
        raw = item if isinstance(item, str) else item.get("value") or item.get("domain") or item.get("net") or ""
        if not isinstance(raw, str) or len(raw) > 1024:
            raise ValueError("scope value exceeds 1024 characters")
    await conn.execute("SELECT pg_advisory_xact_lock(7337741003)")
    normalized, errors = [], []
    for i, item in enumerate(items):
        try:
            entry = normalize_scope(item)
            entry["raw"] = (
                item if isinstance(item, str) else str(item.get("value") or item.get("domain") or item.get("net") or "")
            )
            normalized.append(entry)
        except ValueError as exc:
            errors.append({"index": i, "error": str(exc)})
    if reset and errors:
        raise ValueError("invalid replacement scope; existing scope preserved")
    if reset:
        await conn.execute("DELETE FROM company_scope WHERE company_id=$1", company_id)
    added = 0
    for item in normalized:
        status = await conn.execute(
            "INSERT INTO company_scope(company_id,kind,domain,net,value,reason,raw) VALUES($1,$2,$3,$4,$5,$6,$7) ON CONFLICT DO NOTHING",
            company_id,
            item["kind"],
            item.get("domain"),
            item.get("net"),
            item.get("value"),
            reason,
            item["raw"],
        )
        added += int(status.split()[-1])
    return {
        "scope_added": added,
        "scope_skipped": len(normalized) - added,
        "scope_invalid": len(errors),
        "scope_errors": errors,
    }


async def reattribute(conn=None, *, asset_id=0):
    if conn is None:
        async with pool().acquire() as tx, tx.transaction():
            return await reattribute(tx, asset_id=asset_id)
    db = conn
    await db.execute("SELECT pg_advisory_xact_lock(7337741003)")
    # Explicit assignments survive rebuilding scope-derived attribution. Matching
    # uses canonical fields, never the task association array.
    await db.execute(
        """WITH matches AS (
        SELECT a.id,s.company_id,
            CASE WHEN s.kind='domain' THEN 10000+length(s.domain)
                 WHEN s.kind='cidr' THEN 1000+masklen(s.net)
                 WHEN s.kind='icp' THEN 500 ELSE 100 END AS specificity
        FROM assets a JOIN company_scope s ON
          (s.kind='domain' AND (lower(a.domain)=s.domain OR lower(a.domain) LIKE '%.'||s.domain))
          OR (s.kind IN ('ip','cidr') AND try_inet(a.ip) <<= s.net)
          OR (s.kind='icp' AND (lower(regexp_replace(coalesce(a.icp,''),'[[:space:]]','','g'))=s.value OR lower(regexp_replace(coalesce(a.app_icp,''),'[[:space:]]','','g'))=s.value))
        WHERE (a.company_id IS NULL OR a.company_source='scope')
          AND ($1::bigint=0 OR a.id=$1)
    ), chosen AS (
        SELECT DISTINCT ON (id) id,company_id FROM matches ORDER BY id,specificity DESC,company_id
    ) UPDATE assets a SET company_id=c.company_id,company_source='scope',updated_at=now()
      FROM (SELECT a2.id,ch.company_id FROM assets a2 LEFT JOIN chosen ch ON ch.id=a2.id
            WHERE (a2.company_id IS NULL OR a2.company_source='scope')
              AND ($1::bigint=0 OR a2.id=$1)) c WHERE a.id=c.id""",
        asset_id,
    )
    return await malformed_ip_warning(db)


async def malformed_ip_warning(conn=None):
    rows = await (conn or pool()).fetch(
        "SELECT id,count(*) OVER() AS total FROM assets WHERE coalesce(ip,'')<>'' AND try_inet(ip) IS NULL ORDER BY id LIMIT 5"
    )
    if not rows:
        return ""
    warning = (
        f"{rows[0]['total']} assets have malformed IP values and were excluded from network company attribution; sample IDs: "
        + ", ".join(str(r["id"]) for r in rows)
    )
    logging.getLogger(__name__).warning(warning)
    return warning
