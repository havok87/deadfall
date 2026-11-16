"""Validate and snapshot a retest before admitting its conversation."""

import json
from datetime import datetime, timezone
from fastapi import HTTPException
from deadfall.db.connection import pool
from deadfall.db.records import decoded, insert
from deadfall.server.routes_finding_traffic import locked


def projection(row, *, active=False):
    result = decoded(row)
    result.pop("snapshot", None)
    if active:
        for key in ("notes", "summary", "evidence", "error"):
            result.pop(key, None)
    return result


async def start(ident, body):
    from deadfall.server.conversation_runtime import get_runtime

    notes = body.get("notes", "")
    if not isinstance(notes, str) or len(notes.strip()) > 4000:
        raise HTTPException(400, "retest notes are limited to 4000 characters")
    notes = notes.strip()
    agent = await pool().fetchrow("SELECT * FROM agents WHERE key='retester' AND enabled")
    if not agent:
        raise HTTPException(409, "enable the retester agent before starting a retest")
    for key in ("get_finding_retest_context", "record_finding_retest_result"):
        tool = await pool().fetchrow("SELECT enabled,agents FROM tools WHERE key=$1", key)
        agents = json.loads(tool["agents"]) if tool and isinstance(tool["agents"], str) else tool["agents"] if tool else []
        if not tool or not tool["enabled"] or "retester" not in agents:
            raise HTTPException(409, f"enable and bind {key} to retester")
    runtime = get_runtime()
    if runtime is None:
        raise HTTPException(503, "conversation runtime is unavailable")
    try:
        await runtime.pool.candidates(str(agent["llm_profile_id"]) if agent["llm_profile_id"] else None, rotate=False)
    except (ValueError, RuntimeError) as exc:
        raise HTTPException(503, str(exc)) from exc
    async with pool().acquire() as conn, conn.transaction():
        finding = decoded(await locked(conn, ident))
        existing = await conn.fetchrow(
            "SELECT * FROM finding_retests WHERE finding_id=$1 AND status IN ('pending','running')", ident
        )
        if existing:
            return {"retest": projection(existing), "created": False}, 200
        assets = await conn.fetch("SELECT * FROM assets WHERE id=ANY($1::bigint[]) ORDER BY id", finding["asset_ids"])
        constraints = await conn.fetch(
            "SELECT c.* FROM task_constraints c JOIN tasks t ON t.exploration_id=c.exploration_id WHERE t.id=$1 ORDER BY c.id",
            finding["task_id"],
        )
        conv = await insert("conversations", {
            "agent_key": "retester", "title": f"Retest: {finding['name'] or finding['vulnclass']}",
        }, connection=conn)
        retest = await insert("finding_retests", {
            "finding_id": ident, "conversation_id": conv["id"], "notes": notes,
            "snapshot": {"finding": finding, "assets": [decoded(a) for a in assets],
                         "constraints": [decoded(c) for c in constraints]},
            "status": "running", "started_at": datetime.now(timezone.utc),
        }, connection=conn)
    try:
        await runtime.start(
            conv["id"], "Retest the finding bound to this conversation. " + notes, task_id=finding["task_id"]
        )
    except Exception as exc:
        await pool().execute(
            "UPDATE finding_retests SET status='failed',error=$2,finished_at=now() WHERE id=$1 AND status='running'",
            retest["id"], str(exc)[:4000],
        )
        raise HTTPException(503, "retest could not start; its failed attempt was recorded") from exc
    return {"retest": projection(retest), "created": True}, 202
