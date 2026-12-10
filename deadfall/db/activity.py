from __future__ import annotations
from deadfall.db.connection import pool
from deadfall.db.records import insert, decoded


async def insert_activity(*, activity_type, actor="", target_type="exploration", target_id=None, data=None):
    data = data or {}
    if target_type in ("node", "exploration_node"):
        eid = await pool().fetchval("SELECT exploration_id FROM exploration_nodes WHERE id=$1", target_id)
        node = target_id
    elif target_type == "finding":
        row = await pool().fetchrow(
            "SELECT t.exploration_id,f.node_id FROM findings f JOIN tasks t ON t.id=f.task_id WHERE f.id=$1", target_id
        )
        if not row:
            raise ValueError("finding task not found")
        eid, node = row["exploration_id"], row["node_id"]
    else:
        eid, node = target_id, None
    if not eid:
        raise ValueError("activity requires an exploration")
    payload = dict(
        exploration_id=eid,
        node_id=node,
        kind=activity_type,
        worker=actor,
        summary=data.get("summary", ""),
        detail=data.get("detail", ""),
        metadata=data,
    )
    try:
        return await insert("activity", payload)
    except Exception as exc:
        from deadfall.db.activity_outbox import enqueue_db_outbox

        await enqueue_db_outbox(payload, error=str(exc))
        return {**payload, "id": 0, "spooled": True}


async def list_activities(
    *,
    activity_type=None,
    actor=None,
    target_type=None,
    target_id=None,
    created_after=None,
    created_before=None,
    limit=100,
    offset=0,
):
    node = target_id if target_type in ("node", "exploration_node") else None
    eid = target_id if target_type in (None, "exploration") else None
    rows = await pool().fetch(
        """SELECT * FROM activity WHERE ($1::text IS NULL OR kind=$1) AND ($2::text IS NULL OR worker=$2)
        AND ($3::bigint IS NULL OR exploration_id=$3) AND ($4::bigint IS NULL OR node_id=$4)
        AND ($5::timestamptz IS NULL OR created_at >= $5) AND ($6::timestamptz IS NULL OR created_at <= $6)
        ORDER BY id DESC LIMIT $7 OFFSET $8""",
        activity_type,
        actor,
        eid,
        node,
        created_after,
        created_before,
        limit,
        offset,
    )
    return [decoded(r) for r in rows]


async def delete_activities_before(before):
    return await pool().execute("DELETE FROM activity WHERE created_at<$1", before)
