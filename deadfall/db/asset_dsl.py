from __future__ import annotations

from dataclasses import dataclass

from deadfall.db.connection import pool


@dataclass
class AssetFilter:
    types: list[str] | None = None
    domain_pattern: str | None = None
    ip_range: str | None = None
    port_range: tuple[int, int] | None = None
    technologies: list[str] | None = None
    company_id: int | None = None
    search: str | None = None


def build_query(f: AssetFilter) -> tuple[str, list]:
    clauses: list[str] = []
    params: list = []

    if f.types:
        params.append(f.types)
        clauses.append(f"type = ANY(${len(params)})")

    if f.domain_pattern:
        like = f.domain_pattern.replace("*", "%")
        params.append(like)
        clauses.append(f"domain ILIKE ${len(params)}")

    if f.ip_range:
        params.append(f.ip_range)
        clauses.append(f"try_inet(ip) <<= ${len(params)}::inet")

    if f.port_range:
        params.append(f.port_range[0])
        params.append(f.port_range[1])
        clauses.append(f"port BETWEEN ${len(params) - 1} AND ${len(params)}")

    if f.technologies:
        params.append(f.technologies)
        clauses.append(f"technologies && ${len(params)}")

    if f.company_id is not None:
        params.append(f.company_id)
        clauses.append(f"company_id = ${len(params)}")

    if f.search:
        like = f"%{f.search}%"
        params.append(like)
        idx = len(params)
        clauses.append(f"(domain ILIKE ${idx} OR ip ILIKE ${idx} OR url ILIKE ${idx} OR page_title ILIKE ${idx})")

    where = " AND ".join(clauses) if clauses else "TRUE"
    return where, params


async def search_assets(f: AssetFilter, *, limit: int = 50, offset: int = 0) -> list[dict]:
    where, params = build_query(f)
    params.append(limit)
    params.append(offset)
    sql = f"SELECT * FROM assets WHERE {where} ORDER BY id DESC LIMIT ${len(params) - 1} OFFSET ${len(params)}"
    rows = await pool().fetch(sql, *params)
    return [dict(r) for r in rows]
