from __future__ import annotations

import json

from deadfall.db.connection import pool


async def admit_intent(
    exploration_id: int,
    kind: str,
    payload: dict,
) -> tuple[bool, str]:
    p = pool()

    payload_json = json.dumps(payload, sort_keys=True)

    dup = await p.fetchval(
        "SELECT id FROM exploration_nodes WHERE exploration_id = $1 AND kind = $2 AND payload::text = $3::jsonb::text",
        exploration_id,
        kind,
        payload_json,
    )
    if dup is not None:
        return False, f"duplicate of node {dup}"

    open_count = await p.fetchval(
        "SELECT count(*)::int FROM exploration_nodes"
        " WHERE exploration_id = $1 AND kind = 'intent'"
        " AND state IN ('open', 'running', 'paused')",
        exploration_id,
    )
    if open_count >= 50:
        return False, f"rate limit: {open_count} open intents"

    asset_id = payload.get("asset_id")
    if asset_id is not None:
        task_row = await p.fetchrow(
            "SELECT t.id FROM tasks t JOIN explorations e ON e.id = t.exploration_id WHERE e.id = $1 LIMIT 1",
            exploration_id,
        )
        if task_row:
            scope_count = await p.fetchval(
                "SELECT count(*)::int FROM task_scope WHERE task_id = $1",
                task_row["id"],
            )
            if scope_count > 0:
                in_scope = await p.fetchval(
                    "SELECT EXISTS("
                    "  SELECT 1 FROM task_scope ts"
                    "  JOIN assets a ON a.id = $2"
                    "  WHERE ts.task_id = $1"
                    "  AND ("
                    "    (ts.domain IS NOT NULL AND ("
                    "lower(a.domain) = lower(ts.domain) OR lower(a.domain) LIKE '%.' || lower(ts.domain)))"
                    "    OR (ts.net IS NOT NULL AND try_inet(a.ip) <<= ts.net)"
                    "  )"
                    ")",
                    task_row["id"],
                    asset_id,
                )
                if not in_scope:
                    return False, "asset not in task scope"

    return True, "admitted"
