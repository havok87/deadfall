from __future__ import annotations


from fastapi import APIRouter, Depends, HTTPException

from deadfall.db.connection import pool
from deadfall.db.records import decoded, get, insert, update
from deadfall.db.settings import set_setting
from deadfall.server.auth import require_auth
from deadfall.server.engine import get_engine
from deadfall.server.routes_tasks import _task_or_404
from deadfall.server.task_dto import task_dto, goal_dto

router = APIRouter(prefix="/api", tags=["tasks"], dependencies=[Depends(require_auth)])


async def revive(task_id):
    engine = get_engine()
    state = await _task_or_404(task_id)
    if state["archived_at"]:
        raise HTTPException(409, "restore the archived task first")
    if state["status"] == "running" or engine.get_state(task_id) in ("pending", "running"):
        return
    await pool().execute("UPDATE tasks SET status='created',paused=false,completed_at=NULL WHERE id=$1", task_id)
    if engine._pool and engine._pool._profiles:
        await engine.start_task(task_id)


async def node_for_task(task_id, node_id, kind):
    task = await _task_or_404(task_id)
    row = await get("exploration_nodes", node_id)
    if not row or row["exploration_id"] != task["exploration_id"] or row["kind"] != kind:
        raise HTTPException(404, kind + " not found in task")
    return task, row


@router.post("/tasks/{task_id}/control")
async def control(task_id: int, body: dict):
    await _task_or_404(task_id)
    engine = get_engine()
    action = body.get("action")
    if action == "pause":
        await engine.pause_task(task_id)
        await pool().execute("UPDATE tasks SET status='paused',paused=true WHERE id=$1", task_id)
    elif action == "resume":
        handle = engine._tasks.get(task_id)
        if handle and handle.state.value == "paused":
            await engine.resume_task(task_id)
        else:
            await revive(task_id)
    else:
        raise HTTPException(400, "action must be pause or resume")
    row = await _task_or_404(task_id)
    return {"id": str(task_id), "paused": row["paused"], "queued": row["queued"], "status": row["status"]}


@router.post("/tasks/control/batch")
async def control_batch(body: dict):
    items = []
    for value in dict.fromkeys(body.get("task_ids", [])):
        try:
            result = await control(int(value), body)
            items.append({**result, "ok": True})
        except (HTTPException, ValueError, RuntimeError) as exc:
            items.append({"id": str(value), "ok": False, "error": getattr(exc, "detail", str(exc))})
    return {"items": items}


@router.patch("/tasks/{task_id}/category")
async def category(task_id: int, body: dict):
    await _task_or_404(task_id)
    ident = body.get("category_id")
    ident = int(ident) if ident is not None else None
    if ident and not await get("task_categories", ident):
        raise HTTPException(400, "category not found")
    row = await update("tasks", task_id, {"category_id": ident})
    return await task_dto(row)


@router.post("/tasks/category/batch")
async def category_batch(body: dict):
    items = []
    for value in dict.fromkeys(body.get("task_ids", [])):
        try:
            await category(int(value), body)
            items.append({"id": str(value), "ok": True})
        except (ValueError, HTTPException) as exc:
            items.append({"id": str(value), "ok": False, "error": getattr(exc, "detail", str(exc))})
    return {
        "items": items,
        "category": await get("task_categories", int(body["category_id"])) if body.get("category_id") else None,
    }


@router.post("/tasks/{task_id}/goals")
async def add_goal(task_id: int, body: dict):
    task = await _task_or_404(task_id)
    text = body.get("text", "").strip()
    if not text:
        raise HTTPException(400, "text required")
    row = await insert(
        "exploration_nodes",
        {
            "exploration_id": task["exploration_id"],
            "kind": "goal",
            "state": "open",
            "origin": "human",
            "payload": {"text": text, "vulnclass": body.get("vulnclass", "")},
        },
    )
    await revive(task_id)
    return goal_dto(row)


@router.patch("/tasks/{task_id}/goals/{gid}")
async def edit_goal(task_id: int, gid: int, body: dict):
    task, row = await node_for_task(task_id, gid, "goal")
    if not body.get("text", "").strip():
        raise HTTPException(400, "text required")
    payload = {
        **row["payload"],
        "text": body["text"].strip(),
        "vulnclass": body.get("vulnclass", row["payload"].get("vulnclass", "")),
    }
    row = await update("exploration_nodes", gid, {"payload": payload, "state": "open"})
    await revive(task_id)
    return goal_dto(row)


@router.delete("/tasks/{task_id}/goals/{gid}")
async def delete_goal(task_id: int, gid: int):
    await node_for_task(task_id, gid, "goal")
    await pool().execute("DELETE FROM exploration_nodes WHERE id=$1", gid)
    return {"ok": True}


@router.patch("/tasks/{task_id}/constraints/{cid}")
async def edit_constraint(task_id: int, cid: int, body: dict):
    task = await _task_or_404(task_id)
    row = await get("task_constraints", cid)
    if not row or row["exploration_id"] != task["exploration_id"]:
        raise HTTPException(404, "constraint not found")
    if body.get("kind", row["kind"]) not in ("allow", "deny") or not body.get("text", row["text"]).strip():
        raise HTTPException(400, "kind allow/deny and text required")
    row = await update("task_constraints", cid, {k: body[k] for k in ("kind", "text") if k in body})
    return {**row, "id": str(cid)}


@router.delete("/tasks/{task_id}/constraints/{cid}")
async def delete_constraint(task_id: int, cid: int):
    task = await _task_or_404(task_id)
    result = await pool().execute(
        "DELETE FROM task_constraints WHERE id=$1 AND exploration_id=$2", cid, task["exploration_id"]
    )
    if result == "DELETE 0":
        raise HTTPException(404, "constraint not found")
    return {"ok": True}


@router.get("/tasks/{task_id}/credentials")
async def credentials(task_id: int):
    await _task_or_404(task_id)
    return [dict(r) for r in await pool().fetch("SELECT * FROM task_credentials WHERE task_id=$1 ORDER BY id", task_id)]


@router.post("/tasks/{task_id}/credentials")
async def add_credential(task_id: int, body: dict):
    await _task_or_404(task_id)
    if not body.get("domain") or not body.get("username"):
        raise HTTPException(400, "domain and username required")
    row = await pool().fetchrow(
        "INSERT INTO task_credentials(task_id,domain,username,password,source,note) VALUES($1,$2,$3,$4,'user',$5) ON CONFLICT(task_id,domain,username) DO UPDATE SET password=EXCLUDED.password,note=EXCLUDED.note RETURNING *",
        task_id,
        body["domain"],
        body["username"],
        body.get("password", ""),
        body.get("note", ""),
    )
    return dict(row)


@router.delete("/tasks/{task_id}/credentials/{cid}")
async def delete_credential(task_id: int, cid: int):
    result = await pool().execute("DELETE FROM task_credentials WHERE task_id=$1 AND id=$2", task_id, cid)
    if result == "DELETE 0":
        raise HTTPException(404, "credential not found")
    return {"ok": True}


@router.put("/tasks/{task_id}/llm")
async def llm_chain(task_id: int, body: dict):
    await _task_or_404(task_id)
    ids = list(dict.fromkeys(int(i) for i in body.get("llm_profile_ids", [])))
    active = int(body["active_llm_profile_id"]) if body.get("active_llm_profile_id") else (ids[0] if ids else None)
    if any(i <= 0 for i in ids) or active is not None and active not in ids:
        raise HTTPException(400, "active profile must be in the chain")
    async with pool().acquire() as conn, conn.transaction():
        if len(ids) != await conn.fetchval("SELECT count(*) FROM llm_profiles WHERE id=ANY($1::bigint[])", ids):
            raise HTTPException(400, "profile not found")
        await conn.execute("DELETE FROM task_llm_profiles WHERE task_id=$1", task_id)
        for pos, ident in enumerate(ids):
            await conn.execute(
                "INSERT INTO task_llm_profiles(task_id,profile_id,position) VALUES($1,$2,$3)", task_id, ident, pos
            )
        await conn.execute(
            "UPDATE tasks SET llm_profile_id=$2,active_llm_profile_id=$3,llm_chain_revision=llm_chain_revision+1 WHERE id=$1",
            task_id,
            ids[0] if ids else None,
            active,
        )
    return await task_dto(await _task_or_404(task_id))


@router.get("/tasks/{task_id}/llm/resolution")
async def resolution(task_id: int):
    task = await _task_or_404(task_id)
    chain = await pool().fetch(
        "SELECT p.* FROM task_llm_profiles t JOIN llm_profiles p ON p.id=t.profile_id WHERE t.task_id=$1 ORDER BY t.position",
        task_id,
    )
    default = await pool().fetchrow("SELECT * FROM llm_profiles WHERE is_default ORDER BY id LIMIT 1")
    result = {}
    for key in ("mainagent", "planner", "worker"):
        agent = await get("agents", key, key_column="key")
        bound = await get("llm_profiles", agent["llm_profile_id"]) if agent and agent["llm_profile_id"] else None
        selected = bound or next(
            (p for p in chain if p["id"] == task["active_llm_profile_id"]), chain[0] if chain else default
        )
        result[key] = {
            "profile_id": selected["id"] if selected else None,
            "name": selected["name"] if selected else "",
            "model": selected["model"] if selected else "",
            "format": selected["format"] if selected else "",
            "source": "agent_binding" if bound else "task_chain" if chain else "global_profile",
            "available": selected is not None,
        }
    return result


@router.post("/tasks/{task_id}/assets")
async def attach_assets(task_id: int, body: dict):
    await _task_or_404(task_id)
    if "scope" in body:
        return await register_scope(task_id, body["scope"])
    ids = list(dict.fromkeys(int(i) for i in body.get("asset_ids", [])))
    existing = await pool().fetchval(
        "SELECT count(*) FROM assets WHERE id=ANY($2::bigint[]) AND $1=ANY(task_ids)", task_id, ids
    )
    async with pool().acquire() as conn, conn.transaction():
        if len(ids) != await conn.fetchval("SELECT count(*) FROM assets WHERE id=ANY($1::bigint[])", ids):
            raise HTTPException(400, "asset not found")
        await conn.execute(
            "UPDATE assets SET task_ids=ARRAY(SELECT DISTINCT unnest(task_ids||ARRAY[$1::bigint])) WHERE id=ANY($2::bigint[])",
            task_id,
            ids,
        )
        await conn.execute(
            "UPDATE task_asset_links SET source='manual',source_summary=$3 WHERE task_id=$1 AND asset_id=ANY($2::bigint[])",
            task_id,
            ids,
            body.get("source_summary", "attached manually"),
        )
    return {"requested": len(ids), "attached": len(ids) - existing, "existing": existing, "asset_ids": ids}


@router.delete("/tasks/{task_id}/assets/{asset_id}")
async def detach_asset(task_id: int, asset_id: int):
    await _task_or_404(task_id)
    await pool().execute("UPDATE assets SET task_ids=array_remove(task_ids,$1::bigint) WHERE id=$2", task_id, asset_id)
    return {"detached": asset_id}


@router.get("/tasks/{task_id}/asset-refs")
async def asset_refs(task_id: int, asset_id: int):
    await _task_or_404(task_id)
    from deadfall.db.task_views import CONTEXT

    nodes = await pool().fetch(
        f"""WITH {CONTEXT} SELECT n.*,ctx.task_id AS source_task_id,(ctx.task_id<>$1) AS inherited
        FROM exploration_nodes n JOIN exploration_anchors a ON a.node_id=n.id
        JOIN context_tasks ctx ON ctx.exploration_id=n.exploration_id WHERE a.asset_id=$2 ORDER BY n.id""",
        task_id,
        asset_id,
    )
    return {
        plural: [
            {
                **decoded(n),
                "summary": decoded(n)["payload"].get("text", ""),
                "source_task_id": str(n["source_task_id"]),
                "inherited": n["inherited"],
            }
            for n in nodes
            if n["kind"] == kind
        ]
        for kind, plural in [("intent", "intents"), ("fact", "facts"), ("finding", "findings")]
    }


@router.get("/tasks/{task_id}/intent-assets")
async def intent_assets(task_id: int):
    await _task_or_404(task_id)
    from deadfall.db.task_views import CONTEXT

    rows = await pool().fetch(
        f"""WITH {CONTEXT} SELECT n.id AS intent_id,a.id AS asset_id,a.type,
        coalesce(nullif(a.url,''),nullif(a.domain,''),nullif(a.ip,''),a.app_name,'') AS label,
        coalesce(l.source,'') AS source,coalesce(l.source_summary,'') AS source_summary,
        l.source_node_id,ctx.task_id AS source_task_id,(ctx.task_id<>$1) AS inherited
        FROM assets a JOIN exploration_anchors x ON x.asset_id=a.id
        JOIN exploration_nodes n ON n.id=x.node_id
        JOIN context_tasks ctx ON ctx.exploration_id=n.exploration_id
        LEFT JOIN task_asset_links l ON l.task_id=ctx.task_id AND l.asset_id=a.id
        WHERE n.kind='intent' ORDER BY n.id,a.id""",
        task_id,
    )
    return {"assets": [decoded(r) for r in rows]}


@router.get("/tasks/{task_id}/coverage")
async def coverage(task_id: int):
    task = await _task_or_404(task_id)
    from deadfall.db.task_views import coverage_assets, scope_rows
    from deadfall.db.coverage_ledger import load as load_ledger

    rows_by_type = {}
    assets = await coverage_assets(task_id) if task["coverage_enabled"] else []
    for asset in assets:
        counts = rows_by_type.setdefault(asset["type"], {"type": asset["type"], "total": 0, "tested": 0})
        counts["total"] += 1
        counts["tested"] += int(asset["tested"])
    rows = [rows_by_type[k] for k in sorted(rows_by_type)]
    total = sum(r["total"] for r in rows)
    tested = sum(r["tested"] for r in rows)
    return {
        **await load_ledger(task_id),
        "enabled": task["coverage_enabled"],
        "total": total,
        "denominator": total,
        "scope_rows": len(await scope_rows(task_id)) if task["coverage_enabled"] else 0,
        "tested": tested,
        "pct": tested / total if total else None,
        "untested": total - tested,
        "by_type": [dict(r) for r in rows],
    }


@router.get("/tasks/{task_id}/coverage-graph")
async def coverage_graph(task_id: int):
    task = await _task_or_404(task_id)
    from deadfall.db.task_views import coverage_assets

    assets = await coverage_assets(task_id) if task["coverage_enabled"] else []
    nodes = []
    edges = []
    companies = {}
    for row in assets:
        a = decoded(row)
        key = "a:" + str(a["id"])
        nodes.append(
            {
                **a,
                "key": key,
                "kind": a["type"],
                "label": a.get("url") or a.get("domain") or a.get("ip") or a.get("app_name") or key,
                "asset_id": a["id"],
                "tested": a["tested"],
                "in_scope": True,
            }
        )
        if a["company_id"]:
            company = await get("companies", a["company_id"])
            if company:
                parent = "c:" + str(company["id"])
                companies[parent] = {
                    "key": parent,
                    "kind": "company",
                    "label": company["name"],
                    "company_id": company["id"],
                    "tested": False,
                    "in_scope": False,
                }
                edges.append({"src": key, "dst": parent})
        if a.get("root_domain") and a["type"] != "root_domain":
            parent = "r:" + a["root_domain"]
            companies[parent] = {
                "key": parent,
                "kind": "root_domain",
                "label": a["root_domain"],
                "tested": False,
                "in_scope": False,
            }
            edges.append({"src": key, "dst": parent})
    return {"nodes": [*companies.values(), *nodes], "edges": edges}


@router.post("/tasks/{task_id}/intents/{iid}/control")
async def intent_control(task_id: int, iid: int, body: dict):
    task, node = await node_for_task(task_id, iid, "intent")
    action = body.get("action")
    states = {"pause": "paused", "resume": "open", "cancel": "deleted"}
    if action not in states:
        raise HTTPException(400, "action must be pause, resume, or cancel")
    if action == "cancel" and not body.get("reason", "").strip():
        raise HTTPException(400, "deletion reason required")
    if action == "pause" and node["state"] != "running" or action == "resume" and node["state"] != "paused":
        raise HTTPException(409, "intent state does not permit this action")
    if action == "cancel" and node["state"] not in ("open", "running", "paused"):
        raise HTTPException(409, "only open, running, or paused intents may be cancelled")
    payload = dict(node["payload"])
    if action == "cancel":
        payload["deleted_reason"] = body["reason"]
    if action == "cancel" and body.get("mode") == "hard":
        from deadfall.db.intent_delete import hard_delete

        return {"id": iid, "state": "", "deleted": await hard_delete(task["exploration_id"], iid)}
    else:
        if action in ("pause", "cancel"):
            from deadfall.agent.worker_control import stop

            await stop(iid)
        await update(
            "exploration_nodes",
            iid,
            {
                "state": states[action],
                "payload": payload,
                **({"delete_reason": body["reason"]} if action == "cancel" else {}),
            },
        )
    if action in ("pause", "cancel"):
        from deadfall.agent.worker_control import interrupt

        interrupt(iid)
    if action == "resume":
        await revive(task_id)
    return {"id": iid, "state": states[action]}


@router.post("/tasks/{task_id}/intents/{iid}/rerun")
async def rerun_intent(task_id: int, iid: int):
    task, node = await node_for_task(task_id, iid, "intent")
    if node["state"] not in ("blocked", "exhausted", "stopped"):
        raise HTTPException(409, "intent is not eligible for rerun")
    await update("exploration_nodes", iid, {"state": "open", "blocked_reason": None})
    await revive(task_id)
    return {"id": str(task_id), "reopened": iid, "queued": True}


@router.post("/tasks/{task_id}/intents/rerun-blocked")
async def rerun_blocked(task_id: int):
    task = await _task_or_404(task_id)
    status = await pool().execute(
        "UPDATE exploration_nodes SET state='open',blocked_reason=NULL WHERE exploration_id=$1 AND kind='intent' AND state='blocked'",
        task["exploration_id"],
    )
    await revive(task_id)
    return {"id": str(task_id), "reopened": int(status.split()[-1]), "queued": True}


@router.post("/tasks/{task_id}/intents/{iid}/messages")
async def worker_message(task_id: int, iid: int, body: dict):
    task, node = await node_for_task(task_id, iid, "intent")
    import re

    message = body.get("message", "").strip()
    if not message or len(message) > 4000:
        raise HTTPException(400, "message must contain 1-4000 characters")
    request_id = body.get("request_id", "").strip()
    if not re.fullmatch(r"[A-Za-z0-9_.:-]{1,128}", request_id):
        raise HTTPException(400, "invalid request_id")
    async with pool().acquire() as conn, conn.transaction():
        node = decoded(await conn.fetchrow("SELECT * FROM exploration_nodes WHERE id=$1 FOR UPDATE", iid))
        if request_id:
            previous = await conn.fetchval(
                "SELECT id FROM activity WHERE node_id=$1 AND metadata->>'request_id'=$2", iid, request_id
            )
            if previous:
                return {
                    "id": iid,
                    "state": "running",
                    "accepted": True,
                    "ok": True,
                    "seq": previous,
                    "request_id": request_id,
                }
        if task["paused"] or task["queued"] or task["status"] not in ("running", "created"):
            raise HTTPException(409, "resume the task before continuing a worker")
        if node["state"] != "paused":
            raise HTTPException(409, "pause the worker before sending a message")
        activity = await insert(
            "activity",
            {
                "exploration_id": task["exploration_id"],
                "node_id": iid,
                "worker": "worker",
                "kind": "user",
                "summary": message,
                "detail": message,
                "metadata": {"request_id": request_id},
            },
            connection=conn,
        )
        await update("exploration_nodes", iid, {"state": "running"}, connection=conn)
    get_engine().continue_worker(task_id, iid, message)
    return {
        "id": iid,
        "state": "running",
        "accepted": True,
        "ok": True,
        "seq": activity["id"],
        "request_id": request_id,
        "queued": False,
    }


@router.post("/active")
async def set_active(body: dict):
    task_id = str(body.get("id", ""))
    if task_id:
        await _task_or_404(int(task_id))
    await set_setting("active_task", task_id)
    return {"active": task_id}


async def register_scope(task_id, items):
    from deadfall.db.companies import normalize_scope
    from deadfall.db.asset_service import upsert_asset

    if not isinstance(items, list) or not items:
        raise HTTPException(400, "scope must be a nonempty list")
    normalized = [normalize_scope(item) for item in items]
    added = existing = linked = assets_existing = 0
    async with pool().acquire() as conn, conn.transaction():
        await conn.fetchval("SELECT id FROM tasks WHERE id=$1 FOR UPDATE", task_id)
        for entry in normalized:
            kind = entry["kind"]
            asset = None
            if kind == "domain":
                asset = {"type": "root_domain", "domain": entry["domain"]}
                kind = "root_domain"
            elif kind == "cidr" and entry["net"].num_addresses == 1:
                asset = {"type": "ip", "ip": str(entry["net"].network_address)}
                kind = "ip"
            if asset:
                present = await conn.fetchval(
                    """SELECT id FROM assets WHERE $1=ANY(task_ids) AND type=$2
                    AND ($3::text IS NULL OR domain=$3) AND ($4::text IS NULL OR ip=$4)""",
                    task_id,
                    asset["type"],
                    asset.get("domain"),
                    asset.get("ip"),
                )
                await upsert_asset(asset, task_id=task_id, source="manual", connection=conn)
                assets_existing += int(bool(present))
                linked += int(not present)
            status = await conn.execute(
                "INSERT INTO task_scope(task_id,kind,domain,net,value,source) VALUES($1,$2,$3,$4,$5,'manual') ON CONFLICT DO NOTHING",
                task_id,
                kind,
                entry.get("domain"),
                entry.get("net"),
                entry.get("value"),
            )
            if status == "INSERT 0 1":
                added += 1
            else:
                existing += 1
    return {
        "requested": len(items),
        "assets_linked": linked,
        "assets_existing": assets_existing,
        "scopes_added": added,
        "scopes_existing": existing,
    }
