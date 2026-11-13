from __future__ import annotations

import json
import uuid
from typing import Any, Optional

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from pydantic import BaseModel, Field

from deadfall.db.connection import pool
from deadfall.db.records import decoded
from deadfall.server.task_dto import task_dto, goal_dto
from deadfall.server.ask_operator import (
    respond as _operator_respond,
    list_pending as _operator_list_pending,
    get_request as _operator_get_request,
)
from deadfall.server.auth import require_auth
from deadfall.server.engine import get_engine

router = APIRouter(tags=["tasks"])


# ---------------------------------------------------------------------------
# Request bodies
# ---------------------------------------------------------------------------


class TaskCreate(BaseModel):
    name: str = ""
    category_id: Optional[int] = None
    description: Optional[str] = None
    goal: Optional[str] = None
    company_id: Optional[int] = None
    timeout_seconds: Optional[int] = None
    llm_profile_id: int | None = None
    llm_profile_ids: list[int] = Field(default_factory=list)
    source_task_ids: list[int] = Field(default_factory=list)
    company_ids: list[int] = Field(default_factory=list)
    llm_rotate: bool = False
    plan_heartbeat_seconds: int = 600
    plan_quiet_mode: bool = True
    coverage_enabled: bool = True
    seed_first_intent: bool = False
    intercept_rules: list[dict] = Field(default_factory=list)
    credentials: list[dict] = Field(default_factory=list)


class TaskUpdate(BaseModel):
    name: Optional[str] = None
    category_id: Optional[int] = None
    description: Optional[str] = None
    goal: Optional[str] = None
    company_id: Optional[int] = None
    timeout_seconds: Optional[int] = None
    llm_profile_id: Optional[int] = None
    plan_quiet_mode: Optional[bool] = None
    coverage_enabled: Optional[bool] = None
    pinned: Optional[bool] = None


class ScopeCreate(BaseModel):
    kind: str
    company_id: Optional[int] = None
    domain: Optional[str] = None
    net: Optional[str] = None
    value: Optional[str] = None
    source: Optional[str] = None
    reason: Optional[str] = None


class ConstraintCreate(BaseModel):
    kind: str
    text: str
    origin: Optional[str] = None


class BatchOp(BaseModel):
    action: str
    task_ids: list[int]


class CategoryCreate(BaseModel):
    name: str
    nkey: str = ""


class CategoryUpdate(BaseModel):
    name: Optional[str] = None
    nkey: Optional[str] = None


class TemplateCreate(BaseModel):
    name: str
    nkey: str = ""
    description: Optional[str] = None
    goal: Optional[str] = None
    category_id: Optional[int] = None
    intercept_rules: list[dict] = Field(default_factory=list)


class TemplateUpdate(BaseModel):
    name: Optional[str] = None
    nkey: Optional[str] = None
    description: Optional[str] = None
    goal: Optional[str] = None
    category_id: Optional[int] = None
    intercept_rules: list[dict] = Field(default_factory=list)


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _build_where(clauses: list[str]) -> str:
    return "WHERE " + " AND ".join(clauses) if clauses else ""


def _patch_sets(body: BaseModel, allowed: set[str]) -> tuple[list[str], list[Any]]:
    sets: list[str] = []
    args: list[Any] = []
    for k, v in body.model_dump(exclude_unset=True).items():
        if k not in allowed:
            continue
        args.append(json.dumps(v) if isinstance(v, (dict, list)) else v)
        sets.append(f"{k} = ${len(args)}")
    return sets, args


async def _task_or_404(task_id: int) -> dict:
    row = await pool().fetchrow(
        "SELECT * FROM tasks WHERE id = $1 AND deleted_at IS NULL",
        task_id,
    )
    if not row:
        raise HTTPException(404, "task not found")
    return dict(row)


# ---------------------------------------------------------------------------
# Tasks CRUD
# ---------------------------------------------------------------------------


@router.get("/tasks")
async def list_tasks(
    status: Optional[str] = None,
    category_id: Optional[int] = None,
    company_id: Optional[int] = None,
    search: Optional[str] = None,
    archived: bool = False,
    limit: int = Query(50, ge=1, le=200),
    offset: int = Query(0, ge=0),
    _auth: None = Depends(require_auth),
) -> dict:
    clauses = ["deleted_at IS NULL"]
    args: list[Any] = []
    if status:
        args.append(status)
        clauses.append(f"status = ${len(args)}")
    if category_id is not None:
        args.append(category_id)
        clauses.append(f"category_id = ${len(args)}")
    if company_id is not None:
        args.append(company_id)
        clauses.append(f"company_id = ${len(args)}")
    if search:
        args.append(f"%{search}%")
        clauses.append(f"name ILIKE ${len(args)}")
    if archived:
        clauses.append("archived_at IS NOT NULL")
    else:
        clauses.append("archived_at IS NULL")
    where = _build_where(clauses)
    count_row = await pool().fetchrow(f"SELECT count(*) FROM tasks {where}", *args)
    total = count_row["count"]
    args.extend([limit, offset])
    sql = f"SELECT * FROM tasks {where} ORDER BY pinned_at DESC NULLS LAST,id DESC LIMIT ${len(args) - 1} OFFSET ${len(args)}"
    rows = await pool().fetch(sql, *args)
    from deadfall.db.settings import get_setting

    return {
        "tasks": [await task_dto(r) for r in rows],
        "total": total,
        "active": str(await get_setting("active_task", "") or ""),
    }


@router.post("/tasks", status_code=201)
async def create_task(
    body: TaskCreate,
    _auth: None = Depends(require_auth),
) -> dict:
    from deadfall.db.task_service import create_task as persist_task
    from deadfall.server.goal_gate import validate_goal
    import asyncpg

    try:
        validate_goal(body.goal or "")
        row = await persist_task(body.model_dump())
    except (ValueError, asyncpg.IntegrityConstraintViolationError) as exc:
        raise HTTPException(400, str(exc)) from exc
    try:
        engine = get_engine()
        if engine._pool and engine._pool._profiles:
            await engine.start_task(row["id"])
    except RuntimeError:
        pass  # A task may be configured before any provider is available.
    return await task_dto(await _task_or_404(row["id"]))


@router.get("/tasks/{task_id}")
async def get_task(
    task_id: int,
    _auth: None = Depends(require_auth),
) -> dict:
    return await task_dto(await _task_or_404(task_id))


@router.patch("/tasks/{task_id}")
async def update_task(
    task_id: int,
    body: TaskUpdate,
    _auth: None = Depends(require_auth),
) -> dict:
    await _task_or_404(task_id)
    allowed = {
        "name",
        "category_id",
        "description",
        "goal",
        "company_id",
        "timeout_seconds",
        "llm_profile_id",
        "plan_quiet_mode",
        "coverage_enabled",
    }
    sets, args = _patch_sets(body, allowed)
    if body.pinned is not None:
        sets.append("pinned_at=now()" if body.pinned else "pinned_at=NULL")
    if not sets:
        return await task_dto(await _task_or_404(task_id))
    args.append(task_id)
    sets.append("updated_at = now()")
    sql = f"UPDATE tasks SET {', '.join(sets)} WHERE id = ${len(args)} AND deleted_at IS NULL RETURNING *"
    async with pool().acquire() as conn, conn.transaction():
        row = await conn.fetchrow(sql, *args)
        if not row:
            raise HTTPException(404, "task not found")
        # tasks.goal is the operator's authoritative engagement instruction. The
        # worker reads it from the exploration's root goal node (the user-origin
        # 'goal' node, one per exploration), so an edit must mirror into both the
        # explorations row and that node or the running agent keeps the stale goal.
        if body.goal is not None:
            await conn.execute("UPDATE explorations SET goal=$1 WHERE id=$2", body.goal, row["exploration_id"])
            # A real text change is a new requirement, so any prior completion and its
            # proof no longer apply: reset the goal node to open and drop the stale
            # 'proves' edges, or evaluate_goals keeps reporting the old proof as met.
            changed = await conn.fetch(
                "UPDATE exploration_nodes SET payload = jsonb_set(payload,'{text}', to_jsonb($1::text)), "
                "state = CASE WHEN payload->>'text' IS DISTINCT FROM $1 THEN 'open' ELSE state END, "
                "updated_at=now() WHERE exploration_id=$2 AND kind='goal' AND origin='user' "
                "AND payload->>'text' IS DISTINCT FROM $1 RETURNING id",
                body.goal,
                row["exploration_id"],
            )
            if changed:
                await conn.execute(
                    "DELETE FROM exploration_edges WHERE exploration_id=$1 AND rel='proves' "
                    "AND dst_id = ANY($2::bigint[])",
                    row["exploration_id"],
                    [r["id"] for r in changed],
                )
    return await task_dto(row)


@router.delete("/tasks/{task_id}")
async def delete_task(task_id: int, request: Request, body: dict | None = None, _auth: None = Depends(require_auth)):
    from pathlib import Path
    import shutil

    task = await _task_or_404(task_id)
    options = body or {}
    await get_engine().stop_task(task_id)
    result = {
        "deleted": str(task_id),
        "assets_deleted": 0,
        "assets_detached": 0,
        "traffic_deleted": 0,
        "files_deleted": False,
        "findings_deleted": 0,
        "llm_records_deleted": 0,
    }
    assets = await pool().fetch("SELECT * FROM assets WHERE $1=ANY(task_ids)", task_id)
    async with pool().acquire() as conn, conn.transaction():
        await conn.execute("UPDATE tasks SET deleted_at=now(),queued=false,paused=true WHERE id=$1", task_id)
        if options.get("delete_findings"):
            status = await conn.execute("DELETE FROM findings WHERE task_id=$1", task_id)
            result["findings_deleted"] = int(status.split()[-1])
        if options.get("delete_llm_records"):
            status = await conn.execute("DELETE FROM llm_records WHERE task_id=$1", str(task_id))
            result["llm_records_deleted"] = int(status.split()[-1])
        for asset in assets:
            exclusive = not any(i != task_id for i in asset["task_ids"]) and asset["company_id"] is None
            if options.get("delete_assets") and exclusive:
                referenced = await conn.fetchval(
                    "SELECT 1 FROM exploration_anchors x JOIN exploration_nodes n ON n.id=x.node_id WHERE x.asset_id=$1 AND n.exploration_id<>$2 LIMIT 1",
                    asset["id"],
                    task["exploration_id"],
                )
                if not referenced:
                    await conn.execute("DELETE FROM assets WHERE id=$1", asset["id"])
                    result["assets_deleted"] += 1
                    continue
            await conn.execute("UPDATE assets SET task_ids=array_remove(task_ids,$1) WHERE id=$2", task_id, asset["id"])
            result["assets_detached"] += 1
    if options.get("delete_traffic"):
        from urllib.parse import urlsplit

        hosts = {a["domain"] or a["ip"] or (urlsplit(a["url"]).hostname if a["url"] else "") for a in assets}
        hosts.discard("")
        hosts.discard(None)
        if hosts:
            result["traffic_deleted"], _ = await request.app.state.traffic_store.delete_matching(hosts=list(hosts))
    if options.get("delete_files"):
        directory = Path(request.app.state.data_dir).resolve() / "tasks" / str(task_id)
        if directory.is_dir():
            shutil.rmtree(directory)
            result["files_deleted"] = True
    return result


# ---------------------------------------------------------------------------
# Task lifecycle
# ---------------------------------------------------------------------------


@router.post("/tasks/{task_id}/start")
async def start_task(task_id: int, _auth: None = Depends(require_auth)) -> dict:
    await _task_or_404(task_id)
    engine = get_engine()
    await engine.start_task(task_id)
    return await _task_or_404(task_id)


@router.post("/tasks/{task_id}/stop")
async def stop_task(task_id: int, _auth: None = Depends(require_auth)) -> dict:
    await _task_or_404(task_id)
    engine = get_engine()
    await engine.stop_task(task_id)
    return await _task_or_404(task_id)


@router.post("/tasks/{task_id}/pause")
async def pause_task(task_id: int, _auth: None = Depends(require_auth)) -> dict:
    await _task_or_404(task_id)
    engine = get_engine()
    await engine.pause_task(task_id)
    return await _task_or_404(task_id)


@router.post("/tasks/{task_id}/resume")
async def resume_task(task_id: int, _auth: None = Depends(require_auth)) -> dict:
    await _task_or_404(task_id)
    engine = get_engine()
    await engine.resume_task(task_id)
    return await _task_or_404(task_id)


# ---------------------------------------------------------------------------
# Task scope
# ---------------------------------------------------------------------------


@router.get("/tasks/{task_id}/scope")
async def list_scope(task_id: int, _auth: None = Depends(require_auth)) -> dict:
    await _task_or_404(task_id)
    from deadfall.db.task_views import scope_rows

    return {"scope": await scope_rows(task_id)}


@router.post("/tasks/{task_id}/scope", status_code=201)
async def add_scope(
    task_id: int,
    body: ScopeCreate,
    _auth: None = Depends(require_auth),
) -> dict:
    await _task_or_404(task_id)
    from deadfall.db.companies import normalize_scope

    kind = body.kind
    company_id = body.company_id
    if kind == "company":
        if not company_id:
            value = body.value or ""
            company_id = (
                await pool().fetchval("SELECT id FROM companies WHERE id=$1", int(value))
                if value.isdigit()
                else await pool().fetchval("SELECT id FROM companies WHERE lower(name)=lower($1)", value)
            )
        if not company_id:
            raise HTTPException(400, "company not found")
        domain = net = value = None
    else:
        item = normalize_scope(
            {
                "kind": "domain" if kind in ("root_domain", "subdomain") else "cidr" if kind == "ip" else kind,
                "value": body.value or body.domain or body.net,
            }
        )
        domain, net, value = item.get("domain"), item.get("net"), item.get("value")
        if kind == "domain":
            kind = "root_domain"
        if kind not in ("root_domain", "subdomain", "cidr", "ip", "icp", "keyword"):
            raise HTTPException(400, "invalid task scope kind")
    row = await pool().fetchrow(
        """INSERT INTO task_scope (task_id, kind, company_id, domain, net, value, source, reason, created_at)
           VALUES ($1, $2, $3, $4, $5, $6, $7, $8, now()) ON CONFLICT DO NOTHING RETURNING *""",
        task_id,
        kind,
        company_id,
        domain,
        net,
        value,
        body.source or "manual",
        body.reason,
    )
    if row is None:
        row = await pool().fetchrow(
            """SELECT * FROM task_scope WHERE task_id=$1 AND kind=$2 AND company_id IS NOT DISTINCT FROM $3
            AND domain IS NOT DISTINCT FROM $4 AND net IS NOT DISTINCT FROM $5 AND value IS NOT DISTINCT FROM $6""",
            task_id,
            kind,
            company_id,
            domain,
            net,
            value,
        )
    return decoded(row)


@router.delete("/tasks/{task_id}/scope/{scope_id}")
async def remove_scope(
    task_id: int,
    scope_id: int,
    _auth: None = Depends(require_auth),
) -> dict:
    result = await pool().execute(
        "DELETE FROM task_scope WHERE id = $1 AND task_id = $2",
        scope_id,
        task_id,
    )
    if result != "DELETE 1":
        raise HTTPException(404, "scope entry not found")
    return {"ok": True}


# ---------------------------------------------------------------------------
# Goals (exploration nodes of kind 'goal')
# ---------------------------------------------------------------------------


@router.get("/tasks/{task_id}/goals")
async def list_goals(task_id: int, _auth: None = Depends(require_auth)) -> dict:
    task = await _task_or_404(task_id)
    if not task.get("exploration_id"):
        return []
    rows = await pool().fetch(
        """SELECT * FROM exploration_nodes
           WHERE exploration_id = $1 AND kind = 'goal'
           ORDER BY id""",
        task["exploration_id"],
    )
    return {"goals": [goal_dto(r) for r in rows]}


# ---------------------------------------------------------------------------
# Constraints
# ---------------------------------------------------------------------------


@router.get("/tasks/{task_id}/constraints")
async def list_constraints(task_id: int, _auth: None = Depends(require_auth)) -> dict:
    task = await _task_or_404(task_id)
    if not task.get("exploration_id"):
        return []
    rows = await pool().fetch(
        "SELECT * FROM task_constraints WHERE exploration_id = $1 ORDER BY id",
        task["exploration_id"],
    )
    return {"constraints": [decoded(r) for r in rows]}


@router.post("/tasks/{task_id}/constraints", status_code=201)
async def add_constraint(
    task_id: int,
    body: ConstraintCreate,
    _auth: None = Depends(require_auth),
) -> dict:
    task = await _task_or_404(task_id)
    if not task.get("exploration_id"):
        raise HTTPException(400, "task has no exploration")
    row = await pool().fetchrow(
        """INSERT INTO task_constraints (exploration_id, kind, text, origin, created_at, updated_at)
           VALUES ($1, $2, $3, $4, now(), now()) RETURNING *""",
        task["exploration_id"],
        body.kind,
        body.text,
        body.origin or "human",
    )
    return dict(row)


# ---------------------------------------------------------------------------
# Batch operations
# ---------------------------------------------------------------------------


@router.post("/tasks/batch")
async def batch_tasks(
    body: BatchOp,
    _auth: None = Depends(require_auth),
) -> dict:
    engine = get_engine()
    results: dict[str, list[int]] = {"ok": [], "failed": []}
    for tid in body.task_ids:
        try:
            if body.action == "start":
                await engine.start_task(tid)
            elif body.action == "stop":
                await engine.stop_task(tid)
            elif body.action == "delete":
                await pool().execute(
                    "UPDATE tasks SET deleted_at = now(), updated_at = now() WHERE id = $1 AND deleted_at IS NULL",
                    tid,
                )
            else:
                raise HTTPException(400, f"unknown action: {body.action}")
            results["ok"].append(tid)
        except HTTPException:
            raise
        except Exception:
            results["failed"].append(tid)
    return results


# ---------------------------------------------------------------------------
# Task categories
# ---------------------------------------------------------------------------


@router.get("/task-categories")
async def list_categories(_auth: None = Depends(require_auth)) -> dict:
    rows = await pool().fetch(
        "SELECT c.*, (SELECT count(*) FROM tasks t WHERE t.category_id = c.id AND t.deleted_at IS NULL) AS task_count "
        "FROM task_categories c ORDER BY c.name"
    )
    return {"categories": [decoded(r) for r in rows]}


@router.post("/task-categories", status_code=201)
async def create_category(
    body: CategoryCreate,
    _auth: None = Depends(require_auth),
) -> dict:
    row = await pool().fetchrow(
        """INSERT INTO task_categories (name, nkey, created_at, updated_at)
           VALUES ($1, $2, now(), now()) RETURNING *""",
        body.name,
        body.nkey or uuid.uuid4().hex,
    )
    return dict(row)


@router.patch("/task-categories/{cat_id}")
async def update_category(
    cat_id: int,
    body: CategoryUpdate,
    _auth: None = Depends(require_auth),
) -> dict:
    sets, args = _patch_sets(body, {"name", "nkey"})
    if not sets:
        row = await pool().fetchrow("SELECT * FROM task_categories WHERE id = $1", cat_id)
        if not row:
            raise HTTPException(404, "category not found")
        return dict(row)
    args.append(cat_id)
    sets.append("updated_at = now()")
    sql = f"UPDATE task_categories SET {', '.join(sets)} WHERE id = ${len(args)} RETURNING *"
    row = await pool().fetchrow(sql, *args)
    if not row:
        raise HTTPException(404, "category not found")
    return dict(row)


@router.delete("/task-categories/{cat_id}", status_code=204)
async def delete_category(cat_id: int, _auth: None = Depends(require_auth)) -> None:
    result = await pool().execute("DELETE FROM task_categories WHERE id = $1", cat_id)
    if result != "DELETE 1":
        raise HTTPException(404, "category not found")


# ---------------------------------------------------------------------------
# Task templates
# ---------------------------------------------------------------------------


@router.get("/task-templates")
async def list_templates(_auth: None = Depends(require_auth)) -> dict:
    rows = await pool().fetch("SELECT * FROM task_templates ORDER BY name")
    return {"templates": [decoded(r) for r in rows]}


@router.post("/task-templates", status_code=201)
async def create_template(
    body: TemplateCreate,
    _auth: None = Depends(require_auth),
) -> dict:
    row = await pool().fetchrow(
        """INSERT INTO task_templates (name, nkey, description, goal, category_id,
           intercept_rules, created_at, updated_at)
           VALUES ($1, $2, $3, $4, $5, $6, now(), now()) RETURNING *""",
        body.name,
        body.nkey or uuid.uuid4().hex,
        body.description or "",
        body.goal or "",
        body.category_id,
        json.dumps(body.intercept_rules),
    )
    return dict(row)


@router.patch("/task-templates/{tmpl_id}")
async def update_template(
    tmpl_id: int,
    body: TemplateUpdate,
    _auth: None = Depends(require_auth),
) -> dict:
    allowed = {"name", "nkey", "description", "goal", "category_id", "intercept_rules"}
    sets, args = _patch_sets(body, allowed)
    if not sets:
        row = await pool().fetchrow("SELECT * FROM task_templates WHERE id = $1", tmpl_id)
        if not row:
            raise HTTPException(404, "template not found")
        return dict(row)
    args.append(tmpl_id)
    sets.append("updated_at = now()")
    sql = f"UPDATE task_templates SET {', '.join(sets)} WHERE id = ${len(args)} RETURNING *"
    row = await pool().fetchrow(sql, *args)
    if not row:
        raise HTTPException(404, "template not found")
    return dict(row)


@router.delete("/task-templates/{tmpl_id}", status_code=204)
async def delete_template(tmpl_id: int, _auth: None = Depends(require_auth)) -> None:
    result = await pool().execute("DELETE FROM task_templates WHERE id = $1", tmpl_id)
    if result != "DELETE 1":
        raise HTTPException(404, "template not found")


# ---------------------------------------------------------------------------
# Archive / restore
# ---------------------------------------------------------------------------


class OperatorResponseBody(BaseModel):
    request_id: str
    answer: str


@router.post("/tasks/{task_id}/operator-response")
async def operator_response(
    task_id: int,
    body: OperatorResponseBody,
    _auth: None = Depends(require_auth),
) -> dict:
    await _task_or_404(task_id)
    req = _operator_get_request(body.request_id)
    if req is None or req.task_id != task_id:
        raise HTTPException(404, "operator request not found")
    _operator_respond(body.request_id, body.answer)
    return {"status": "ok", "request_id": body.request_id}


@router.get("/tasks/{task_id}/operator-requests")
async def list_operator_requests(
    task_id: int,
    _auth: None = Depends(require_auth),
) -> list[dict]:
    await _task_or_404(task_id)
    from dataclasses import asdict

    return [asdict(r) for r in _operator_list_pending(task_id)]
