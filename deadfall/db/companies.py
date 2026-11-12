from __future__ import annotations

import ipaddress
import re
import uuid

from deadfall.db.connection import pool
from deadfall.db.records import get, insert, update
from deadfall.db.nkey import generate_nkey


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
    return await insert(
        "companies",
        {
            "name": name,
            "nkey": (generate_nkey(name) or "company") + "-" + uuid.uuid4().hex[:8],
            "logo": logo if logo is not None else description,
        },
    )


async def update_company(company_id, **fields):
    if "description" in fields:
        fields["logo"] = fields.pop("description")
    return await update("companies", company_id, fields)


async def delete_company(company_id):
    status = await pool().execute("DELETE FROM companies WHERE id=$1", company_id)
    return status != "DELETE 0"


def normalize_scope(item):
    value = item if isinstance(item, str) else item.get("value") or item.get("domain") or item.get("net") or ""
    kind = "" if isinstance(item, str) else item.get("kind", "")
    value = value.strip()
    if not value or len(value) > 2048:
        raise ValueError("empty or oversized scope value")
    if not kind:
        try:
            ipaddress.ip_network(value, strict=False)
            kind = "cidr" if "/" in value else "ip"
        except ValueError:
            kind = "domain"
    if kind in ("ip", "cidr"):
        return {"kind": "cidr", "net": ipaddress.ip_network(value, strict=False)}
    if kind == "domain":
        domain = value.removeprefix("*.").rstrip(".").lower()
        if not re.fullmatch(r"[a-z0-9_.-]+", domain) or "." not in domain:
            raise ValueError("invalid scope domain")
        return {"kind": kind, "domain": domain}
    if kind in ("icp", "keyword"):
        return {"kind": kind, "value": value}
    raise ValueError("unsupported scope kind")


async def write_scope(conn, company_id, items, reason="", reset=False):
    if len(items) > 1000:
        raise ValueError("too many scope entries")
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
    db = conn or pool()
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
          OR (s.kind='icp' AND (a.icp=s.value OR a.app_icp=s.value))
          OR (s.kind='keyword' AND concat_ws(' ',a.app_name,a.page_title,a.app_description) ILIKE '%'||s.value||'%')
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
