from __future__ import annotations

import json
from typing import Any, Optional

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from pydantic import BaseModel, Field, StrictBool, StrictInt, field_validator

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
    source_task_ids: list[StrictInt] = Field(default_factory=list, max_length=8)
    company_ids: list[StrictInt] = Field(default_factory=list)
    llm_rotate: bool = False
    plan_heartbeat_seconds: int = 600
    plan_quiet_mode: bool = True
    coverage_enabled: bool = True
    seed_first_intent: bool = False
    target_gate: StrictBool = False
    scanner_user_agent: Optional[str] = None
    intercept_rules: list[dict] = Field(default_factory=list)
    credentials: list[dict] = Field(default_factory=list)

    @field_validator("scanner_user_agent")
    @classmethod
    def valid_scanner_ua(cls, value):
        if value is None:
            return None
        from deadfall.llmpool.provider import validate_user_agent
        return validate_user_agent(value)

    @field_validator("name")
    @classmethod
    def task_name(cls, value):
        value = value.strip()
        if len(value) > 200:
            raise ValueError("name must contain at most 200 characters")
        return value

    @field_validator("company_ids")
    @classmethod
    def companies(cls, value):
        from deadfall.db.task_validation import company_ids
        return company_ids(value)

    @field_validator("source_task_ids", mode="before")
    @classmethod
    def sources(cls, value):
        from deadfall.db.task_validation import source_ids
        return source_ids(value)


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
    pinned: Optional[StrictBool] = None
    target_gate: Optional[StrictBool] = None
    scanner_user_agent: Optional[str] = None

    @field_validator("scanner_user_agent")
    @classmethod
    def valid_update_scanner_ua(cls, value):
        if value is None:
            return None
        from deadfall.llmpool.provider import validate_user_agent
        return validate_user_agent(value)

    @field_validator("name")
    @classmethod
    def valid_name(cls, value):
        from deadfall.db.task_validation import metadata
        return metadata({"name": value})["name"]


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
        if k == "target_gate" and v is None:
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
    request: Request = None,
    _auth: None = Depends(require_auth),
) -> dict:
    from deadfall.db.task_validation import metadata
    from deadfall.db.lifecycle import lock_task
    if request is not None and len(await request.body()) > 16 * 1024:
        raise HTTPException(413, "request body too large")
    try:
        metadata(body.model_dump(exclude_unset=True))
    except ValueError as exc:
        raise HTTPException(400, str(exc)) from exc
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
        "target_gate",
        "scanner_user_agent",
    }
    sets, args = _patch_sets(body, allowed)
    if body.pinned is not None:
        sets.append("pinned_at=coalesce(pinned_at,now())" if body.pinned else "pinned_at=NULL")
    if not sets:
        return await task_dto(await _task_or_404(task_id))
    args.append(task_id)
    sets.append("updated_at = now()")
    sql = f"UPDATE tasks SET {', '.join(sets)} WHERE id = ${len(args)} AND deleted_at IS NULL RETURNING *"
    async with pool().acquire() as conn, conn.transaction():
        await lock_task(conn, task_id)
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
    from deadfall.server.task_deletion import delete_task as remove

    try:
        return await remove(task_id, request.app.state.data_dir, body or {}, get_engine())
    except ValueError as exc:
        raise HTTPException(409, str(exc)) from exc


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
    request: Request,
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
                from deadfall.server.task_deletion import delete_task as remove
                await remove(tid, request.app.state.data_dir, {}, engine)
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
    request: Request = None,
    _auth: None = Depends(require_auth),
) -> dict:
    return await _save_named("task_categories", body, request=request)


@router.patch("/task-categories/{cat_id}")
async def update_category(
    cat_id: int,
    body: CategoryUpdate,
    request: Request = None,
    _auth: None = Depends(require_auth),
) -> dict:
    return await _save_named("task_categories", body, ident=cat_id, request=request)


async def _save_named(table, body, *, ident=None, request=None):
    import asyncpg
    from deadfall.db.task_validation import save_named
    if request is not None and len(await request.body()) > (16 * 1024 if table == "task_categories" else 128 * 1024):
        raise HTTPException(413, "request body too large")
    data = body.model_dump(exclude_unset=True)
    data.pop("nkey", None)
    try:
        row = await save_named(table, data, ident=ident)
    except ValueError as exc:
        raise HTTPException(400, str(exc)) from exc
    except asyncpg.UniqueViolationError as exc:
        raise HTTPException(409, "name already exists") from exc
    except asyncpg.ForeignKeyViolationError as exc:
        raise HTTPException(400, "category not found") from exc
    if row is None:
        raise HTTPException(404, "category not found" if table == "task_categories" else "template not found")
    return row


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
    rows = await pool().fetch("SELECT * FROM task_templates ORDER BY updated_at DESC,id DESC")
    return {"templates": [decoded(r) for r in rows]}


@router.post("/task-templates", status_code=201)
async def create_template(
    body: TemplateCreate,
    request: Request = None,
    _auth: None = Depends(require_auth),
) -> dict:
    return await _save_named("task_templates", body, request=request)


@router.patch("/task-templates/{tmpl_id}")
async def update_template(
    tmpl_id: int,
    body: TemplateUpdate,
    request: Request = None,
    _auth: None = Depends(require_auth),
) -> dict:
    return await _save_named("task_templates", body, ident=tmpl_id, request=request)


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
