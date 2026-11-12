from __future__ import annotations

import json

from deadfall.db.connection import pool


async def get_asset(asset_id: int) -> dict | None:
    row = await pool().fetchrow("SELECT * FROM assets WHERE id = $1", asset_id)
    return dict(row) if row else None


async def list_assets(
    *,
    company_id: int | None = None,
    type: str | None = None,
    limit: int = 50,
    offset: int = 0,
) -> list[dict]:
    clauses: list[str] = []
    args: list[object] = []
    idx = 1
    if company_id is not None:
        clauses.append(f"company_id = ${idx}")
        args.append(company_id)
        idx += 1
    if type is not None:
        clauses.append(f"type = ${idx}")
        args.append(type)
        idx += 1
    args.extend([limit, offset])
    where = ("WHERE " + " AND ".join(clauses)) if clauses else ""
    sql = f"SELECT * FROM assets {where} ORDER BY id LIMIT ${idx} OFFSET ${idx + 1}"
    rows = await pool().fetch(sql, *args)
    return [dict(r) for r in rows]


async def create_asset(
    *,
    type: str,
    company_id: int | None = None,
    domain: str | None = None,
    ip: str | None = None,
    url: str | None = None,
    extra: dict | None = None,
) -> dict | None:
    row = await pool().fetchrow(
        """INSERT INTO assets (type, company_id, domain, ip, url, extra)
           VALUES ($1, $2, $3, $4, $5, $6)
           RETURNING *""",
        type,
        company_id,
        domain,
        ip,
        url,
        json.dumps(extra or {}),
    )
    return dict(row) if row else None


async def update_asset(asset_id: int, **fields: object) -> dict | None:
    allowed = ("type", "domain", "ip", "url", "extra")
    sets = []
    args: list[object] = []
    idx = 1
    for col in allowed:
        if col in fields:
            val = fields[col]
            if col == "extra" and val is not None:
                val = json.dumps(val)
            sets.append(f"{col} = ${idx}")
            args.append(val)
            idx += 1
    if not sets:
        return await get_asset(asset_id)
    sets.append("updated_at = now()")
    args.append(asset_id)
    sql = f"UPDATE assets SET {', '.join(sets)} WHERE id = ${idx} RETURNING *"
    row = await pool().fetchrow(sql, *args)
    return dict(row) if row else None


async def delete_asset(asset_id: int) -> bool:
    result = await pool().execute("DELETE FROM assets WHERE id = $1", asset_id)
    return result == "DELETE 1"


async def upsert_ip(ip: str, bound_domains: list[str] | None = None) -> dict:
    row = await pool().fetchrow(
        """INSERT INTO assets (type, ip, bound_domains)
           VALUES ('ip', $1, $2)
           ON CONFLICT (ip) WHERE type = 'ip'
           DO UPDATE SET bound_domains = array_cat(assets.bound_domains, $2),
                         updated_at = now()
           RETURNING *""",
        ip,
        bound_domains or [],
    )
    return dict(row) if row else {}


async def upsert_subdomain(domain: str, record_type: str, record_value: list[str]) -> dict:
    row = await pool().fetchrow(
        """INSERT INTO assets (type, domain, record_type, record_value)
           VALUES ('subdomain', $1, $2, $3)
           ON CONFLICT (domain, COALESCE(record_type, '')) WHERE type = 'subdomain'
           DO UPDATE SET record_value = $3,
                         updated_at = now()
           RETURNING *""",
        domain,
        record_type,
        record_value,
    )
    return dict(row) if row else {}


async def upsert_http_service(
    url: str,
    *,
    status_code: int | None = None,
    content_length: int | None = None,
    page_title: str = "",
) -> dict:
    row = await pool().fetchrow(
        """INSERT INTO assets (type, service_type, url, status_code, content_length, page_title)
           VALUES ('service', 'http', $1, $2, $3, $4)
           ON CONFLICT (url) WHERE type = 'service' AND service_type = 'http'
           DO UPDATE SET status_code = COALESCE($2, assets.status_code),
                         content_length = COALESCE($3, assets.content_length),
                         page_title = COALESCE(NULLIF($4, ''), assets.page_title),
                         updated_at = now()
           RETURNING *""",
        url,
        status_code,
        content_length,
        page_title,
    )
    return dict(row) if row else {}


async def search_assets(pattern: str, *, company_id: int | None = None, limit: int = 50, offset: int = 0) -> list[dict]:
    if company_id is not None:
        rows = await pool().fetch(
            """SELECT * FROM assets
               WHERE COALESCE(domain, ip, url) ILIKE $1 AND company_id = $2
               ORDER BY id LIMIT $3 OFFSET $4""",
            f"%{pattern}%",
            company_id,
            limit,
            offset,
        )
    else:
        rows = await pool().fetch(
            """SELECT * FROM assets
               WHERE COALESCE(domain, ip, url) ILIKE $1
               ORDER BY id LIMIT $2 OFFSET $3""",
            f"%{pattern}%",
            limit,
            offset,
        )
    return [dict(r) for r in rows]
