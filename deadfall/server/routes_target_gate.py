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
async def set_gate(request: Request, body: dict, actor: dict = Depends(require_auth)):
    if type(body.get("target_gate")) is not bool:
        raise HTTPException(400, "target_gate must be boolean")
    scope = await ref(request)
    await exists(scope)
    table = "tasks" if scope[0] == "task_id" else "conversations"
    old_val = None
    exploration_id = None
    async with pool().acquire() as conn, conn.transaction():
        # Take the exclusive lifecycle lock before the target advisory lock;
        # upgrading a shared task lock here can deadlock concurrent editors.
        if scope[0] == "task_id":
            from deadfall.db.lifecycle import lock_task
            trow = await lock_task(conn, scope[1])
            old_val = bool(trow["target_gate"])
            exploration_id = trow["exploration_id"]
        else:
            crow = await conn.fetchrow("SELECT id, target_gate FROM conversations WHERE id=$1 FOR UPDATE", scope[1])
            old_val = bool(crow["target_gate"]) if crow else False
        await lock_scope(conn, scope)
        await conn.execute(f"UPDATE {table} SET target_gate=$2 WHERE id=$1", scope[1], body["target_gate"])
        if exploration_id and old_val != body["target_gate"]:
            actor_name = str((actor or {}).get("sub") or "operator")
            state_label = "enabled" if body["target_gate"] else "disabled"
            await conn.execute(
                "INSERT INTO activity(exploration_id, kind, worker, summary, detail, metadata) "
                "VALUES($1, 'target_gate_change', $2, $3, $4, $5::jsonb)",
                exploration_id,
                actor_name,
                f"Target gate {state_label} by {actor_name}",
                f"target_gate changed from {old_val} to {body['target_gate']}",
                json.dumps({"old": old_val, "new": body["target_gate"], "actor": actor_name}),
            )
    return {"target_gate": body["target_gate"], "scope": scope_dto(scope)}


@router.get("/target-gate/posture")
async def target_gate_posture():
    """Authenticated security posture summary for live console warning banner (PARITY-039)."""
    rows = await pool().fetch(
        "SELECT id, name, target_gate FROM tasks "
        "WHERE deleted_at IS NULL AND archived_at IS NULL AND status = 'running' AND NOT paused "
        "ORDER BY id DESC"
    )
    ungated = [{"id": str(r["id"]), "name": r["name"] or f"Task #{r['id']}"} for r in rows if not r["target_gate"]]
    gated_count = sum(1 for r in rows if r["target_gate"])
    ex = await exemptions()
    return {
        "tasks_running": len(rows),
        "tasks_gated_running": gated_count,
        "tasks_ungated_running": len(ungated),
        "ungated_tasks": ungated,
        "exemptions_count": len(ex.get("exemptions") or []),
    }


@router.get("/tasks/{task_id}/egress-grants")
async def list_egress_grants(task_id: int):
    """Return operator-owned egress grants, unapproved coverage scope, and recent decisions (PARITY-038)."""
    from deadfall.guard.egress_grants import compute_unapproved_scope

    await exists(("task_id", task_id))
    grant_rows = await pool().fetch(
        "SELECT * FROM task_egress_grants WHERE task_id = $1 ORDER BY id DESC",
        task_id,
    )
    grants = [decoded(r) for r in grant_rows]
    approved = [g for g in grants if g["status"] == "approved"]
    pending = [g for g in grants if g["status"] == "pending"]

    scope_rows = await pool().fetch(
        "SELECT kind, domain, net, value, source FROM task_scope WHERE task_id = $1 ORDER BY id",
        task_id,
    )
    unapproved_scope = compute_unapproved_scope([decoded(r) for r in scope_rows], approved)
    decision_rows = await pool().fetch(
        "SELECT * FROM task_egress_decisions WHERE task_id = $1 ORDER BY id DESC LIMIT 50",
        task_id,
    )
    return {
        "grants": grants,
        "pending_requests": pending,
        "unapproved_scope": unapproved_scope,
        "decisions": [decoded(r) for r in decision_rows],
    }


@router.post("/tasks/{task_id}/egress-grants", status_code=201)
async def create_egress_grant(task_id: int, body: dict, actor: dict = Depends(require_auth)):
    from deadfall.guard.egress_grants import normalize_grant_value, snapshot_company_scope

    await exists(("task_id", task_id))
    kind = str(body.get("kind") or "domain").strip().lower()
    try:
        value = normalize_grant_value(kind, str(body.get("value") or ""))
    except ValueError as exc:
        raise HTTPException(400, str(exc)) from exc
    note = str(body.get("note") or "").strip()[:500]
    approver = str((actor or {}).get("sub") or "operator")

    async with pool().acquire() as conn, conn.transaction():
        frozen: list[dict[str, str]] = []
        if kind == "company":
            cid = int(value)
            if not await conn.fetchval("SELECT id FROM companies WHERE id = $1", cid):
                raise HTTPException(404, "company not found")
            frozen = await snapshot_company_scope(conn, cid)
        row = await conn.fetchrow(
            "INSERT INTO task_egress_grants"
            "(task_id, kind, value, status, frozen_entries, note, requested_by, approved_by, approved_at) "
            "VALUES($1, $2, $3, 'approved', $4::jsonb, $5, $6, $6, now()) RETURNING *",
            task_id,
            kind,
            value,
            json.dumps(frozen),
            note,
            approver,
        )
        # Mark any matching pending request as approved.
        await conn.execute(
            "UPDATE task_egress_grants SET status='approved', approved_by=$4, approved_at=now(), updated_at=now() "
            "WHERE task_id=$1 AND kind=$2 AND value=$3 AND status='pending' AND id<>$5",
            task_id,
            kind,
            value,
            approver,
            row["id"],
        )
    return decoded(row)


@router.post("/tasks/{task_id}/egress-grants/{grant_id}/approve")
async def approve_egress_grant(task_id: int, grant_id: int, actor: dict = Depends(require_auth)):
    from deadfall.guard.egress_grants import snapshot_company_scope

    await exists(("task_id", task_id))
    approver = str((actor or {}).get("sub") or "operator")
    async with pool().acquire() as conn, conn.transaction():
        row = await conn.fetchrow(
            "SELECT * FROM task_egress_grants WHERE id = $1 AND task_id = $2 FOR UPDATE",
            grant_id,
            task_id,
        )
        if not row:
            raise HTTPException(404, "egress grant not found")
        frozen = decoded(row).get("frozen_entries") or []
        if row["kind"] == "company" and not frozen:
            frozen = await snapshot_company_scope(conn, int(row["value"]))
        updated = await conn.fetchrow(
            "UPDATE task_egress_grants SET status='approved', frozen_entries=$2::jsonb, "
            "approved_by=$3, approved_at=now(), revoked_at=NULL, updated_at=now() "
            "WHERE id=$1 RETURNING *",
            grant_id,
            json.dumps(frozen),
            approver,
        )
    return decoded(updated)


@router.post("/tasks/{task_id}/egress-grants/{grant_id}/revoke")
async def revoke_egress_grant(task_id: int, grant_id: int):
    await exists(("task_id", task_id))
    updated = await pool().fetchrow(
        "UPDATE task_egress_grants SET status='revoked', revoked_at=now(), updated_at=now() "
        "WHERE id=$1 AND task_id=$2 RETURNING *",
        grant_id,
        task_id,
    )
    if not updated:
        raise HTTPException(404, "egress grant not found")
    return decoded(updated)


@router.delete("/tasks/{task_id}/egress-grants/{grant_id}")
async def delete_egress_grant(task_id: int, grant_id: int):
    await exists(("task_id", task_id))
    deleted = await pool().fetchval(
        "DELETE FROM task_egress_grants WHERE id=$1 AND task_id=$2 RETURNING id",
        grant_id,
        task_id,
    )
    if not deleted:
        raise HTTPException(404, "egress grant not found")
    return {"ok": True, "deleted": grant_id}


@router.get("/tasks/{task_id}/egress-decisions")
async def list_egress_decisions(task_id: int, limit: int = 100):
    await exists(("task_id", task_id))
    capped = max(1, min(int(limit), 500))
    rows = await pool().fetch(
        "SELECT * FROM task_egress_decisions WHERE task_id = $1 ORDER BY id DESC LIMIT $2",
        task_id,
        capped,
    )
    return {"decisions": [decoded(r) for r in rows]}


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
