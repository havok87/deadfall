from __future__ import annotations

from fastapi import HTTPException

from deadfall.db.connection import pool


VALID_ACTIONS = {"approve", "block", "redirect"}


async def intervene(node_id: int, *, action: str, message: str = "") -> dict:
    if action not in VALID_ACTIONS:
        raise HTTPException(400, f"invalid action: {action}")

    state_map = {"approve": "open", "block": "blocked", "redirect": "open"}
    new_state = state_map[action]

    row = await pool().fetchrow(
        "UPDATE exploration_nodes SET state = $1, updated_at = now() WHERE id = $2 RETURNING *",
        new_state,
        node_id,
    )
    if row is None:
        raise HTTPException(404, "node not found")

    if message:
        from deadfall.db.activity import insert_activity

        await insert_activity(
            activity_type=action, actor="human", target_type="node", target_id=node_id, data={"detail": message}
        )

    return dict(row)
