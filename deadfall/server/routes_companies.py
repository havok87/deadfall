from __future__ import annotations


from fastapi import APIRouter, Depends, HTTPException

from deadfall.db import companies
from deadfall.db.connection import pool
from deadfall.db.records import insert
from deadfall.server.auth import require_auth

router = APIRouter(prefix="/api/companies", tags=["companies"], dependencies=[Depends(require_auth)])


@router.get("")
async def list_companies():
    return await companies.list_companies()


@router.post("", status_code=201)
async def create_company(body: dict):
    name = " ".join(body.get("name", "").split())
    if not name:
        raise HTTPException(400, "name required")
    async with pool().acquire() as conn, conn.transaction():
        await conn.execute("SELECT pg_advisory_xact_lock(7337741003)")
        if await conn.fetchval(
            "SELECT id FROM companies WHERE lower(regexp_replace(trim(name),'[[:space:]]+',' ','g'))=lower($1)", name
        ):
            raise HTTPException(409, "company name already exists")
        row = await insert(
            "companies",
            {
                "name": name,
                "logo": body.get("logo", ""),
                "nkey": name.lower(),
            },
            connection=conn,
        )
        try:
            counts = await companies.write_scope(conn, row["id"], body.get("scope", []), "api")
        except ValueError as exc:
            raise HTTPException(400, str(exc)) from exc
        await companies.reattribute(conn)
    return {"id": row["id"], "created": True, **counts}


@router.post("/reattribute")
async def reattribute():
    await companies.reattribute()
    return {"ok": True}


@router.get("/{ident}")
async def get_company(ident: int):
    row = await companies.get_company(ident)
    if not row:
        raise HTTPException(404, "company not found")
    return {
        "company": row,
        "scope": [
            dict(r) for r in await pool().fetch("SELECT * FROM company_scope WHERE company_id=$1 ORDER BY id", ident)
        ],
    }


@router.delete("/{ident}")
async def delete_company(ident: int, body: dict | None = None):
    async with pool().acquire() as conn, conn.transaction():
        await conn.execute("SELECT pg_advisory_xact_lock(7337741003)")
        if not await conn.fetchval("SELECT id FROM companies WHERE id=$1 FOR UPDATE", ident):
            raise HTTPException(404, "company not found")
        assets_deleted = 0
        if (body or {}).get("delete_assets") is True:
            status = await conn.execute("DELETE FROM assets WHERE company_id=$1", ident)
            assets_deleted = int(status.split()[-1])
        await conn.execute("DELETE FROM companies WHERE id=$1", ident)
        await companies.reattribute(conn)
    return {"ok": True, "deleted": 1, "assets_deleted": assets_deleted}


@router.post("/{ident}/scope")
async def add_scope(ident: int, body: dict):
    await get_company(ident)
    async with pool().acquire() as conn, conn.transaction():
        await conn.execute("SELECT pg_advisory_xact_lock(7337741003)")
        try:
            result = await companies.write_scope(
                conn, ident, body.get("scope", []), body.get("reason", ""), bool(body.get("reset"))
            )
        except ValueError as exc:
            raise HTTPException(400, str(exc)) from exc
        warning = await companies.reattribute(conn)
    return {
        "ok": True,
        **result,
        "added": result["scope_added"],
        "skipped": result["scope_skipped"],
        "invalid": result["scope_invalid"],
        "errors": [f"Row {e['index'] + 1}: {e['error']}" for e in result["scope_errors"]],
        "warnings": [warning] if warning else [],
    }
