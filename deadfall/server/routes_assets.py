from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, Query

from deadfall.db.asset_query import compile_dsl
from deadfall.db.asset_service import upsert_asset
from deadfall.db.connection import pool
from deadfall.db.records import decoded, get, delete
from deadfall.server.auth import require_auth

router = APIRouter(tags=["assets"], dependencies=[Depends(require_auth)])


@router.get("/assets")
async def list_assets(
    company_id: int = 0,
    task_id: int = 0,
    type: str = "",
    dsl: str = "",
    search: str = "",
    limit: int = Query(50, ge=1, le=1000),
    offset: int = Query(0, ge=0),
):
    try:
        where, args = compile_dsl(dsl or search)
    except ValueError as exc:
        raise HTTPException(400, str(exc)) from exc
    clauses = [f"({where})"]
    if not type and not (company_id or task_id or dsl or search):
        type = "root_domain"
    for key, value in [("type", type), ("company_id", company_id), ("task_id", task_id)]:
        if value:
            args.append(value)
            clauses.append(f"${len(args)} = ANY(task_ids)" if key == "task_id" else f"{key}=${len(args)}")
    where = " AND ".join(clauses)
    total = await pool().fetchval(f"SELECT count(*) FROM assets WHERE {where}", *args)
    rows = await pool().fetch(
        f"SELECT * FROM assets WHERE {where} ORDER BY last_seen DESC,id DESC LIMIT ${len(args) + 1} OFFSET ${len(args) + 2}",
        *args,
        limit,
        offset,
    )
    assets = [decoded(r) for r in rows]
    if task_id:
        links = {
            r["asset_id"]: dict(r)
            for r in await pool().fetch("SELECT * FROM task_asset_links WHERE task_id=$1", task_id)
        }
        for a in assets:
            a.update({k: v for k, v in links.get(a["id"], {}).items() if k.startswith("source")})
    return {"count": len(assets), "total": total, "assets": assets}


@router.get("/assets/counts")
async def asset_counts(task_id: int = 0, company_id: int = 0):
    rows = await pool().fetch(
        "SELECT type,count(*) AS count FROM assets WHERE ($1::bigint=0 OR $1=ANY(task_ids)) AND ($2::bigint=0 OR company_id=$2) GROUP BY type",
        task_id,
        company_id,
    )
    return {r["type"]: r["count"] for r in rows}


@router.post("/assets")
async def insert_assets(body: dict):
    # Retain the Python single-item API alongside the source bulk contract.
    if "assets" not in body:
        try:
            return await upsert_asset(body)
        except ValueError as exc:
            raise HTTPException(400, str(exc)) from exc
    results, errors = [], []
    for i, asset in enumerate(body["assets"]):
        try:
            row = await upsert_asset(asset, int(body.get("task_id", 0)))
            results.append({"index": i, "id": row["id"], "type": row["type"]})
        except (ValueError, TypeError) as exc:
            errors.append({"index": i, "error": str(exc)})
    return {"results": results, "errors": errors}


@router.delete("/assets")
async def delete_assets(body: dict):
    ids = [int(i) for i in body.get("ids", [])]
    if not ids:
        raise HTTPException(400, "ids required")
    status = await pool().execute("DELETE FROM assets WHERE id=ANY($1::bigint[])", ids)
    return {"deleted": int(status.split()[-1])}


@router.get("/assets/{asset_id}")
async def get_asset(asset_id: int):
    row = await get("assets", asset_id)
    if row is None:
        raise HTTPException(404, "asset not found")
    return row


@router.patch("/assets/{asset_id}")
async def update_asset(asset_id: int, body: dict):
    import asyncpg
    from deadfall.db.asset_service import update_asset as persist

    await get_asset(asset_id)
    if set(body) - {"company_id", "domain", "ip", "url", "port", "service_name", "extra"}:
        raise HTTPException(400, "unsupported asset fields")
    try:
        return await persist(asset_id, body)
    except ValueError as exc:
        raise HTTPException(400, str(exc)) from exc
    except asyncpg.UniqueViolationError as exc:
        raise HTTPException(409, "asset identity already exists") from exc


@router.delete("/assets/{asset_id}", status_code=204)
async def delete_asset(asset_id: int):
    if not await delete("assets", asset_id):
        raise HTTPException(404, "asset not found")
