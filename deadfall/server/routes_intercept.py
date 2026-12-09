from __future__ import annotations

import ipaddress
import json
import re

from fastapi import APIRouter, Depends, HTTPException, Query, Request

from deadfall.db.connection import pool
from deadfall.db.records import decoded, get, insert, update, delete
from deadfall.db.settings import get_setting, set_setting
from deadfall.intercept.engine import get_interceptor
from deadfall.intercept.risk import with_risk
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
        if data.get("match_type") not in ("string", "regex", "argv"):
            raise HTTPException(400, "invalid rule match type")
        if data.get("match_type") == "argv":
            from deadfall.intercept.argv import parse_pattern

            if data.get("match_target") != "tool_input":
                raise HTTPException(400, "argv rules require tool_input")
            try:
                parse_pattern(data.get("pattern"))
            except (TypeError, ValueError) as exc:
                raise HTTPException(400, str(exc)) from exc
        if data.get("match_type") == "regex":
            try:
                re.compile(data["pattern"])
            except re.error as exc:
                raise HTTPException(400, "invalid regular expression") from exc
        if data.get("action") not in ("allow", "deny", "ask"):
            raise HTTPException(400, "action must be allow / deny / ask")
    else:
        from deadfall.db.asset_intercept_match import _KINDS

        if data.get("kind") not in _KINDS:
            raise HTTPException(400, "invalid rule kind")
        if not data.get("pattern"):
            raise HTTPException(400, "pattern required")
        if data["kind"] == "cidr":
            try:
                ipaddress.ip_network(data["pattern"], strict=False)
            except ValueError as exc:
                raise HTTPException(400, "invalid CIDR") from exc
        if data["kind"] == "domain_suffix":
            raw_p = str(data["pattern"]).strip().lower()
            if raw_p.startswith("*."):
                raw_p = raw_p[2:]
            elif raw_p.startswith("*"):
                raw_p = raw_p[1:]
            suffix = raw_p.strip(".")
            if not suffix or "*" in suffix or ".." in suffix or any(ch.isspace() for ch in suffix):
                raise HTTPException(400, "invalid domain suffix pattern")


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
            with_risk({k: v for k, v in decoded(r).items() if k != "audit"})
            for r in await pool().fetch("SELECT * FROM intercept_pending WHERE status='pending' ORDER BY id")
        ]
    }


@router.get("/intercept/pending/{ident}")
@router.get("/intercept/history/{ident}")
async def detail(ident: int):
    row = await get("intercept_pending", ident)
    if not row:
        raise HTTPException(404, "approval not found")
    if row["status"] == "pending":
        from deadfall.intercept.argv import always_allow_prefix

        try:
            row["always_allow_prefix"] = " ".join(always_allow_prefix(row["tool_name"], row["tool_input"]))
        except (ValueError, TypeError):
            pass
    return with_risk(row)


@router.post("/intercept/pending/{ident}/always-allow")
async def always_allow(ident: int):
    from deadfall.intercept.argv import always_allow_prefix, parse_pattern

    # Derive only from the stored request. The current approval stays pending.
    async with pool().acquire() as conn, conn.transaction():
        pending = decoded(await conn.fetchrow("SELECT * FROM intercept_pending WHERE id=$1 FOR UPDATE", ident))
        if not pending:
            raise HTTPException(404, "approval not found")
        if pending["status"] != "pending":
            raise HTTPException(409, "approval is no longer pending")
        try:
            tokens = always_allow_prefix(pending["tool_name"], pending["tool_input"])
        except (ValueError, TypeError) as exc:
            raise HTTPException(400, str(exc)) from exc
        pattern = json.dumps(tokens, separators=(",", ":"))
        # Different pending approvals can derive the same prefix concurrently.
        await conn.execute("SELECT pg_advisory_xact_lock(hashtextextended($1,0))", "always-allow:" + pattern)
        rows = await conn.fetch(
            "SELECT * FROM intercept_rules WHERE enabled AND match_type='argv' "
            "AND match_target='tool_input' AND action='allow' ORDER BY id FOR SHARE"
        )
        rule = None
        for row in rows:
            try:
                if parse_pattern(row["pattern"]) == tokens:
                    rule = decoded(row)
                    break
            except (ValueError, TypeError):
                continue
        created = rule is None
        if created:
            rule = await insert("intercept_rules", {
                "name": "always-allow: " + " ".join(tokens),
                "match_target": "tool_input", "match_type": "argv", "pattern": pattern,
                "action": "allow", "priority": -1000, "enabled": True,
                "timeout_enabled": True, "timeout_seconds": 60, "timeout_action": "deny",
            }, connection=conn)
    await get_interceptor().load_rules_from_db()
    return {"rule": rule, "created": created}


async def resolve(ident, decision, reason="", request=None, actor=None):
    if decision not in ("allowed", "denied"):
        raise HTTPException(400, "decision must be allowed or denied")
    from deadfall.intercept.audit import resolve as settle

    row = await settle(
        ident,
        decision,
        "allow" if decision == "allowed" else "deny",
        reason,
        "human",
        approver=(actor or {}).get("sub", ""),
        address=request.client.host if request and request.client else "",
    )
    if not row:
        raise HTTPException(409, "approval is no longer pending")
    get_interceptor().resolve_pending(ident, decision)
    return decoded(row)


@router.post("/intercept/pending/{ident}/decide")
async def decide(ident: int, body: dict, request: Request, actor: dict = Depends(require_auth)):
    await resolve(ident, body.get("decision"), body.get("reason", ""), request, actor)
    return {"ok": True}


@router.post("/intercept/pending/batch-decide")
async def batch_decide(body: dict, request: Request, actor: dict = Depends(require_auth)):
    ids, decision = body.get("ids"), body.get("decision")
    if decision not in ("allowed", "denied"):
        raise HTTPException(400, "decision must be allowed or denied")
    if not isinstance(ids, list) or not 1 <= len(ids) <= 100:
        raise HTTPException(400, "ids must list between 1 and 100 pending ids")
    if any(not isinstance(ident, int) or isinstance(ident, bool) or ident <= 0 for ident in ids):
        raise HTTPException(400, "ids must contain positive integers")
    results = []
    for ident in dict.fromkeys(ids):
        try:
            if not await get("intercept_pending", ident):
                raise HTTPException(404, "approval not found")
            await resolve(ident, decision, "", request, actor)
            results.append({"id": ident, "ok": True})
        except HTTPException as exc:
            results.append({"id": ident, "ok": False, "error": str(exc.detail)})
        except ValueError as exc:
            results.append({"id": ident, "ok": False, "error": str(exc)})
        except Exception:
            import logging
            logging.getLogger(__name__).exception("batch approval %s failed", ident)
            results.append({"id": ident, "ok": False, "error": "decision could not be saved; reload and retry"})
    decided = sum(item["ok"] for item in results)
    return {"decided": decided, "failed": len(results) - decided, "results": results}


@router.post("/intercept/pending/{ident}/allow")
async def allow(ident: int, body: dict, request: Request, actor: dict = Depends(require_auth)):
    return await resolve(ident, "allowed", body.get("reason", ""), request, actor)


@router.post("/intercept/pending/{ident}/deny")
async def deny(ident: int, body: dict, request: Request, actor: dict = Depends(require_auth)):
    return await resolve(ident, "denied", body.get("reason", ""), request, actor)


@router.get("/intercept/history")
@router.get("/intercept/task/{task_id}")
async def history(
    request: Request,
    status: str = "",
    tool: str = "",
    agent: str = "",
    q: str = "",
    source: str = "",
    decision_source: str = "",
    decided_by: str = "",
    page: int = Query(1, ge=1),
    size: int = Query(50, ge=1, le=500),
):
    args, clauses = [], []
    task_id = request.path_params.get("task_id")
    if not task_id:
        clauses.append("status<>'pending'")
    for column, value in [
        ("task_id", task_id),
        ("status", status),
        ("tool_name", tool),
        ("agent_name", agent),
        ("decision_source", decision_source or source),
        ("decided_by", decided_by),
    ]:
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
    return {
        "items": [with_risk({k: v for k, v in decoded(r).items() if k != "audit"}) for r in rows],
        "total": total,
        "page": page,
        "page_size": size,
    }


@router.get("/intercept/history/{ident}/execution")
async def execution(ident: int):
    row = await detail(ident)
    audit = row.get("audit") or {}
    if audit.get("correlation") != "exact" or not audit.get("tool_use_id"):
        return {
            "conversation_id": row["conversation_id"],
            "task_id": row["task_id"],
            "items": [],
            "correlation": audit.get("correlation", "unavailable"),
        }
    if row["conversation_id"]:
        items = await pool().fetch(
            """SELECT * FROM conversation_activities WHERE conversation_id=$1 AND tool_use_id=$2
            AND id >= $3 AND kind IN ('tool_use','tool_result') AND metadata->>'run_id'=$4 ORDER BY id""",
            row["conversation_id"],
            audit["tool_use_id"],
            audit.get("activity_anchor", 0),
            audit.get("run_id"),
        )
    elif row["task_id"] and row["task_id"].isdigit():
        items = await pool().fetch(
            """SELECT a.* FROM activity a JOIN tasks t ON t.exploration_id=a.exploration_id
            WHERE t.id=$1 AND a.tool_use_id=$2 AND a.id >= $3 AND a.kind IN ('tool_use','tool_result')
            AND a.worker=$4 AND a.node_id IS NOT DISTINCT FROM $5 AND a.main_seg IS NOT DISTINCT FROM $6
            AND a.metadata->>'run_id'=$7
            ORDER BY a.id""",
            int(row["task_id"]),
            audit["tool_use_id"],
            audit.get("activity_anchor", 0),
            audit.get("agent_key"),
            audit.get("node_id"),
            audit.get("main_seg"),
            audit.get("run_id"),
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
    return {
        "enabled": False,
        "llm_profile_id": None,
        "mode": "closed",
        "fail_action": "ask",
        "timeout_seconds": 15,
        "ask_timeout_seconds": 300,
        "ask_timeout_action": "deny",
        **(await get_setting("intercept.judge") or {}),
    }


@router.put("/intercept/judge")
async def save_judge(body: dict):
    if body.get("mode", "closed") not in ("closed", "freeform"):
        raise HTTPException(400, "invalid judge mode")
    if body.get("fail_action", "ask") not in ("allow", "deny", "ask"):
        raise HTTPException(400, "invalid judge fallback action")
    for field, default in (("timeout_seconds", 15), ("ask_timeout_seconds", 300)):
        if type(body.get(field, default)) is not int or body.get(field, default) < 1:
            raise HTTPException(400, "invalid judge timeout")
    if body.get("ask_timeout_action", "deny") not in ("allow", "deny"):
        raise HTTPException(400, "invalid judge approval timeout action")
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
