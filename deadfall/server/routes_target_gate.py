from __future__ import annotations

import hashlib
import json

from fastapi import APIRouter, Depends, HTTPException, Request

from deadfall.db.connection import pool
from deadfall.db.records import decoded
from deadfall.intercept.targets import exemptions, lock_scope, validate_exemptions
from deadfall.server.auth import require_auth

router = APIRouter(prefix="/api", tags=["target approvals"], dependencies=[Depends(require_auth)])


async def ref(request):
    if "task_id" in request.path_params:
        return "task_id", int(request.path_params["task_id"])
    ident = int(request.path_params["conversation_id"])
    await exists(("conversation_id", ident))
    from deadfall.server.conversation_scope import task_for_conversation
    try:
        owner = await task_for_conversation(ident)
    except ValueError as exc:
        raise HTTPException(409, str(exc)) from exc
    return ("task_id", owner) if owner else ("conversation_id", ident)


async def exists(scope):
    column, ident = scope
    table = "tasks" if column == "task_id" else "conversations"
    if not await pool().fetchval(f"SELECT id FROM {table} WHERE id=$1", ident):
        raise HTTPException(404, "scope not found")


@router.get("/tasks/{task_id}/target-pins")
@router.get("/conversations/{conversation_id}/target-pins")
async def pins(request: Request):
    scope = await ref(request)
    await exists(scope)
    rows = await pool().fetch(
        f"SELECT p.*,i.audit->'targets'->0->>'resolver' AS resolver,"
        "i.audit->'targets'->0->>'resolved_at' AS resolved_at,"
        "i.audit->>'approver_addr' AS decided_from FROM target_pins p "
        "LEFT JOIN intercept_pending i ON i.id=p.pending_id "
        f"WHERE p.{scope[0]}=$1 ORDER BY p.id DESC", scope[1])
    return {"pins": [pin_dto(r) for r in rows]}


def pin_dto(row):
    value = decoded(row)
    return {**value, "status": value["state"], "name_only_effective": value["name_only"],
            "decided_by": value["approved_by"], "intercept_id": value["pending_id"],
            "resolver": value.get("resolver") or "system",
            "resolved_at": value.get("resolved_at") or value["created_at"],
            "decided_from": value.get("decided_from") or ""}


@router.post("/tasks/{task_id}/target-pins/{pin_id}/revoke")
@router.post("/conversations/{conversation_id}/target-pins/{pin_id}/revoke")
async def revoke(request: Request, pin_id: int):
    scope = await ref(request)
    await exists(scope)
    async with pool().acquire() as conn, conn.transaction():
        await lock_scope(conn, scope)
        row = await conn.fetchrow(f"SELECT * FROM target_pins WHERE id=$1 AND {scope[0]}=$2 FOR UPDATE", pin_id, scope[1])
        if not row:
            raise HTTPException(404, "pin not found in this scope")
        if row["state"] == "active":
            row = await conn.fetchrow(
                "UPDATE target_pins SET state='revoked',revoked_at=now(),revoked_reason='operator' WHERE id=$1 RETURNING *", pin_id)
            # A displayed request for the previous pin cannot resurrect it later.
            await conn.execute(
                f"UPDATE intercept_pending SET status='denied',decided_at=now(),decided_by='human',"
                "reason=reason || ' Approval cancelled when the operator revoked the target pin.' "
                f"WHERE {scope[0]}=$1 AND status='pending' AND decision_source='target' "
                "AND audit->'targets'->0->>'host'=$2 AND (audit->'targets'->0->>'port')::int=$3",
                str(scope[1]) if scope[0] == "task_id" else scope[1], row["host"], row["port"])
    return pin_dto(row)


def scope_dto(scope):
    return {"kind": "tasks" if scope[0] == "task_id" else "conversations", "id": str(scope[1])}


@router.get("/tasks/{task_id}/target-gate")
@router.get("/conversations/{conversation_id}/target-gate")
async def gate_state(request: Request):
    scope = await ref(request)
    await exists(scope)
    from deadfall.intercept.targets import enabled
    return {"target_gate": await enabled(scope), "scope": scope_dto(scope)}


@router.patch("/tasks/{task_id}/target-gate")
@router.patch("/conversations/{conversation_id}/target-gate")
async def set_gate(request: Request, body: dict):
    if type(body.get("target_gate")) is not bool:
        raise HTTPException(400, "target_gate must be boolean")
    scope = await ref(request)
    await exists(scope)
    table = "tasks" if scope[0] == "task_id" else "conversations"
    async with pool().acquire() as conn, conn.transaction():
        # Take the exclusive lifecycle lock before the target advisory lock;
        # upgrading a shared task lock here can deadlock concurrent editors.
        if scope[0] == "task_id":
            from deadfall.db.lifecycle import lock_task
            await lock_task(conn, scope[1])
        else:
            await conn.execute("SELECT id FROM conversations WHERE id=$1 FOR UPDATE", scope[1])
        await lock_scope(conn, scope)
        await conn.execute(f"UPDATE {table} SET target_gate=$2 WHERE id=$1", scope[1], body["target_gate"])
    return {"target_gate": body["target_gate"], "scope": scope_dto(scope)}


@router.get("/target-gate/exemptions")
async def get_exemptions():
    return await exemptions()


@router.put("/target-gate/exemptions")
async def put_exemptions(body: dict, actor: dict = Depends(require_auth)):
    values = validate_exemptions(body.get("exemptions", []))
    raw = json.dumps(values, separators=(",", ":"))
    digest = hashlib.sha256(raw.encode()).hexdigest()
    async with pool().acquire() as conn, conn.transaction():
        await conn.execute("SELECT pg_advisory_xact_lock(hashtextextended('target-exemptions',0))")
        await conn.execute(
            "INSERT INTO target_exemption_changes(exemptions,digest,changed_by) VALUES($1::jsonb,$2,$3)",
            raw, digest, actor.get("sub", "human"))
    return await exemptions()


@router.get("/target-gate/exemptions/history")
async def exemption_history():
    rows = await pool().fetch(
        "SELECT *,lag(exemptions,1,'[]'::jsonb) OVER (ORDER BY id) AS before "
        "FROM target_exemption_changes ORDER BY id DESC LIMIT 100")
    return {"changes": [{**decoded(r), "after": decoded(r)["exemptions"]} for r in rows]}
