from __future__ import annotations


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


async def create_asset(*, type, company_id=None, domain=None, ip=None, url=None, extra=None):
    from deadfall.db.asset_service import upsert_asset

    data = {
        k: v
        for k, v in dict(type=type, company_id=company_id, domain=domain, ip=ip, url=url, extra=extra).items()
        if v is not None
    }
    return await upsert_asset(data)


async def update_asset(asset_id: int, **fields: object) -> dict | None:
    from deadfall.db.asset_service import update_asset as persist

    return await persist(asset_id, fields)


async def delete_asset(asset_id: int) -> bool:
    result = await pool().execute("DELETE FROM assets WHERE id = $1", asset_id)
    return result == "DELETE 1"


async def upsert_ip(ip, bound_domains=None):
    from deadfall.db.asset_service import upsert_asset

    return await upsert_asset(dict(type="ip", ip=ip, bound_domains=bound_domains or []))


async def upsert_subdomain(domain, record_type, record_value):
    from deadfall.db.asset_service import upsert_asset

    return await upsert_asset(dict(type="subdomain", domain=domain, record_type=record_type, record_value=record_value))


async def upsert_http_service(url, *, status_code=None, content_length=None, page_title=""):
    from deadfall.db.asset_service import upsert_asset

    return await upsert_asset(
        dict(type="service", url=url, status_code=status_code, content_length=content_length, page_title=page_title)
    )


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
