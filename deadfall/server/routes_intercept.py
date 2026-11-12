from __future__ import annotations

import ipaddress
import re

from fastapi import APIRouter, Depends, HTTPException, Query, Request

from deadfall.db.connection import pool
from deadfall.db.records import decoded, get, insert, update, delete
from deadfall.db.settings import get_setting, set_setting
from deadfall.intercept.engine import get_interceptor
from deadfall.server.auth import require_auth

router = APIRouter(prefix="/api", tags=["intercept"], dependencies=[Depends(require_auth)])


def target(request):
    if "task_id" in request.path_params:
        return "task_intercept_rules", int(request.path_params["task_id"])
    return ("asset_intercept_rules" if request.url.path.startswith("/api/asset-intercept") else "intercept_rules"), None


async def rule(request):
    table, task_id = target(request)
    ident = int(request.path_params["ident"])
    row = await get(table, ident)
    if not row or task_id is not None and row["task_id"] != task_id:
        raise HTTPException(404, "rule not found")
    return table, row


def validate(data, table):
    if table == "intercept_rules":
        if data.get("match_type") == "regex":
            try:
                re.compile(data["pattern"])
            except re.error as exc:
                raise HTTPException(400, "invalid regular expression") from exc
        if data.get("action") not in ("allow", "deny", "ask"):
            raise HTTPException(400, "action must be allow / deny / ask")
    else:
        if data.get("kind") not in {
            "exact_domain",
            "exact_ip",
            "exact_url",
            "fuzzy_domain",
            "fuzzy_ip",
            "fuzzy_url",
            "cidr",
        }:
            raise HTTPException(400, "invalid rule kind")
        if not data.get("pattern"):
            raise HTTPException(400, "pattern required")
        if data["kind"] == "cidr":
            try:
                ipaddress.ip_network(data["pattern"], strict=False)
            except ValueError as exc:
                raise HTTPException(400, "invalid CIDR") from exc


@router.get("/intercept/rules")
@router.get("/asset-intercept/rules")
@router.get("/tasks/{task_id}/intercept-rules")
async def list_rules(request: Request):
    table, task_id = target(request)
    rows = await pool().fetch(
        f"SELECT * FROM {table}" + (" WHERE task_id=$1" if task_id else "") + " ORDER BY id",
        *([task_id] if task_id else []),
    )
    return {"rules": [decoded(r) for r in rows]}


@router.post("/intercept/rules", status_code=201)
@router.post("/asset-intercept/rules")
@router.post("/tasks/{task_id}/intercept-rules")
async def create_rule(request: Request, body: dict):
    table, task_id = target(request)
    data = {k: v for k, v in body.items() if k not in ("id", "builtin", "task_id", "created_at", "updated_at")}
    if task_id:
        data["task_id"] = task_id
        data.setdefault("action", "block")
    validate(data, table)
    row = await insert(table, data)
    await get_interceptor().load_rules_from_db()
    return row


@router.put("/intercept/rules/{ident}")
@router.patch("/intercept/rules/{ident}")
@router.put("/asset-intercept/rules/{ident}")
@router.put("/tasks/{task_id}/intercept-rules/{ident}")
async def edit_rule(request: Request, body: dict):
    table, current = await rule(request)
    data = {k: v for k, v in body.items() if k not in ("id", "builtin", "task_id", "created_at", "updated_at")}
    validate({**current, **data}, table)
    row = await update(table, current["id"], data)
    await get_interceptor().load_rules_from_db()
    return row


@router.delete("/intercept/rules/{ident}")
@router.delete("/asset-intercept/rules/{ident}")
@router.delete("/tasks/{task_id}/intercept-rules/{ident}")
async def delete_rule(request: Request):
    table, row = await rule(request)
    await delete(table, row["id"])
    await get_interceptor().load_rules_from_db()
    return {"deleted": row["id"]}


@router.post("/intercept/rules/{ident}/toggle")
@router.post("/asset-intercept/rules/{ident}/toggle")
@router.post("/tasks/{task_id}/intercept-rules/{ident}/toggle")
async def toggle_rule(request: Request, body: dict):
    table, row = await rule(request)
    enabled = bool(body.get("enabled", not row["enabled"]))
    await update(table, row["id"], {"enabled": enabled})
    await get_interceptor().load_rules_from_db()
    return {"ok": True, "enabled": enabled}


@router.get("/intercept/pending")
async def pending():
    return {
        "pending": [
            decoded(r) for r in await pool().fetch("SELECT * FROM intercept_pending WHERE status='pending' ORDER BY id")
        ]
    }


@router.get("/intercept/pending/{ident}")
@router.get("/intercept/history/{ident}")
async def detail(ident: int):
    row = await get("intercept_pending", ident)
    if not row:
        raise HTTPException(404, "approval not found")
    return row


async def resolve(ident, decision, reason=""):
    if decision not in ("allowed", "denied"):
        raise HTTPException(400, "decision must be allowed or denied")
    row = await pool().fetchrow(
        "UPDATE intercept_pending SET status=$2,reason=$3,decided_at=now() WHERE id=$1 AND status='pending' RETURNING *",
        ident,
        decision,
        reason,
    )
    if not row:
        raise HTTPException(409, "approval is no longer pending")
    get_interceptor().resolve_pending(ident, decision)
    return decoded(row)


@router.post("/intercept/pending/{ident}/decide")
async def decide(ident: int, body: dict):
    await resolve(ident, body.get("decision"), body.get("reason", ""))
    return {"ok": True}


@router.post("/intercept/pending/{ident}/allow")
async def allow(ident: int, body: dict):
    return await resolve(ident, "allowed", body.get("reason", ""))


@router.post("/intercept/pending/{ident}/deny")
async def deny(ident: int, body: dict):
    return await resolve(ident, "denied", body.get("reason", ""))


@router.get("/intercept/history")
@router.get("/intercept/task/{task_id}")
async def history(
    request: Request,
    status: str = "",
    tool: str = "",
    agent: str = "",
    q: str = "",
    page: int = Query(1, ge=1),
    size: int = Query(50, ge=1, le=500),
):
    args, clauses = [], []
    task_id = request.path_params.get("task_id")
    if not task_id:
        clauses.append("status<>'pending'")
    for column, value in [("task_id", task_id), ("status", status), ("tool_name", tool), ("agent_name", agent)]:
        if value:
            args.append(value)
            clauses.append(f"{column}=${len(args)}")
    if q:
        args.append("%" + q + "%")
        clauses.append(f"(tool_input::text ILIKE ${len(args)} OR reason ILIKE ${len(args)})")
    where = " AND ".join(clauses) or "TRUE"
    total = await pool().fetchval(f"SELECT count(*) FROM intercept_pending WHERE {where}", *args)
    rows = await pool().fetch(
        f"SELECT * FROM intercept_pending WHERE {where} ORDER BY id DESC LIMIT ${len(args) + 1} OFFSET ${len(args) + 2}",
        *args,
        size,
        (page - 1) * size,
    )
    return {"items": [decoded(r) for r in rows], "total": total, "page": page, "page_size": size}


@router.get("/intercept/history/{ident}/execution")
async def execution(ident: int):
    row = await detail(ident)
    if row["conversation_id"]:
        items = await pool().fetch(
            "SELECT * FROM conversation_activities WHERE conversation_id=$1 AND created_at >= $2 ORDER BY id LIMIT 200",
            row["conversation_id"],
            row["created_at"],
        )
    elif row["task_id"] and row["task_id"].isdigit():
        items = await pool().fetch(
            "SELECT a.* FROM activity a JOIN tasks t ON t.exploration_id=a.exploration_id WHERE t.id=$1 AND a.created_at >= $2 ORDER BY a.id LIMIT 200",
            int(row["task_id"]),
            row["created_at"],
        )
    else:
        items = []
    return {"conversation_id": row["conversation_id"], "task_id": row["task_id"], "items": [decoded(i) for i in items]}


@router.get("/intercept/tool-config")
async def tool_config():
    return {"enabled_tools": sorted(get_interceptor().enabled_tools)}


@router.put("/intercept/tool-config")
async def save_tool_config(body: dict):
    enabled = body.get("enabled_tools", [])
    if not isinstance(enabled, list) or not all(isinstance(x, str) for x in enabled):
        raise HTTPException(400, "enabled_tools must be a list of names")
    await set_setting("intercept.enabled_tools", enabled)
    get_interceptor().enabled_tools = frozenset(enabled)
    return {"ok": True}


@router.get("/intercept/judge")
async def judge_config():
    return await get_setting("intercept.judge") or {"enabled": False, "llm_profile_id": None}


@router.put("/intercept/judge")
async def save_judge(body: dict):
    if body.get("fail_action", "allow") not in ("allow", "deny", "ask"):
        raise HTTPException(400, "invalid judge fallback action")
    if not isinstance(body.get("timeout_seconds", 15), int) or body.get("timeout_seconds", 15) < 1:
        raise HTTPException(400, "invalid judge timeout")
    previous = await get_setting("intercept.judge") or {}
    await set_setting("intercept.judge", {**previous, **body})
    return {"ok": True}


@router.get("/intercept/judge/usage")
async def judge_usage(days: int = 30):
    rows = await pool().fetch(
        "SELECT date_trunc('day',ts) AS date,count(*) AS calls,coalesce(sum(input_tokens),0) AS input_tokens,coalesce(sum(output_tokens),0) AS output_tokens FROM llm_usage WHERE worker='intercept_judge' AND ts>now()-($1::int*interval '1 day') GROUP BY 1 ORDER BY 1",
        max(1, min(days, 365)),
    )
    return {
        "calls": sum(r["calls"] for r in rows),
        "input_tokens": sum(r["input_tokens"] for r in rows),
        "output_tokens": sum(r["output_tokens"] for r in rows),
        "daily": [dict(r) for r in rows],
    }
