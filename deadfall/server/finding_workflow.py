from __future__ import annotations

from fastapi import HTTPException

from deadfall.db.connection import pool

_TRANSITIONS: dict[str, set[str]] = {
    "pending": {"confirmed", "false_positive"},
    "confirmed": {"remediated", "false_positive"},
}

_REOPEN_TARGET = "pending"


async def transition_finding(finding_id: int, new_status: str, *, reason: str = "") -> dict:
    row = await pool().fetchrow("SELECT * FROM findings WHERE id = $1", finding_id)
    if row is None:
        raise HTTPException(404, "finding not found")

    current = row["status"]

    if new_status == _REOPEN_TARGET and current != _REOPEN_TARGET:
        pass  # reopen is always valid
    elif new_status not in _TRANSITIONS.get(current, set()):
        raise HTTPException(
            400,
            f"invalid transition: {current} -> {new_status}",
        )

    updated = await pool().fetchrow(
        "UPDATE findings SET status = $1 WHERE id = $2 RETURNING *",
        new_status,
        finding_id,
    )

    if reason:
        from deadfall.db.activity import insert_activity

        await insert_activity(
            activity_type="status_transition",
            actor="human",
            target_type="finding",
            target_id=finding_id,
            data={"detail": reason},
        )

    return dict(updated)
