"""Edit skill prerequisites independently of an intent's execution history."""

from __future__ import annotations

import json

from deadfall.agent.skill_policy import validate_selection
from deadfall.db.connection import pool


async def set_selection(exploration_id: int, intent_id: int, data: dict, *, available=None) -> dict:
    chosen = validate_selection(data, available)
    async with pool().acquire() as conn, conn.transaction():
        row = await conn.fetchrow(
            "SELECT * FROM exploration_nodes WHERE id=$1 AND exploration_id=$2 AND kind='intent' FOR UPDATE",
            intent_id,
            exploration_id,
        )
        if not row:
            raise ValueError("Intent does not belong to this task")
        if row["state"] == "running":
            raise ValueError("Pause this worker before changing its skill selection")
        state = row["state"]
        if state == "blocked" and (row["blocked_reason"] or "").startswith("Skill prerequisites blocked:"):
            state = "open"
        await conn.execute(
            "UPDATE exploration_nodes SET payload=payload||$3::jsonb||"
            "jsonb_build_object('skill_revision',coalesce((payload->>'skill_revision')::bigint,0)+1),state=$4,"
            "blocked_reason=CASE WHEN $4='open' THEN NULL ELSE blocked_reason END,updated_at=now() "
            "WHERE id=$1 AND exploration_id=$2",
            intent_id,
            exploration_id,
            json.dumps(chosen),
            state,
        )
    return {"intent_id": intent_id, "state": state, **chosen}
