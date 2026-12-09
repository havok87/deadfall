from __future__ import annotations

import json
from typing import Any

from deadfall.db.connection import pool
from deadfall.db import sanitize


# --- explorations ---


async def get_exploration(exploration_id: int) -> dict | None:
    row = await pool().fetchrow("SELECT * FROM explorations WHERE id = $1", exploration_id)
    return dict(row) if row else None


async def list_explorations(
    *,
    status: str | None = None,
    limit: int = 50,
    offset: int = 0,
) -> list[dict]:
    clauses: list[str] = []
    args: list[Any] = []
    if status is not None:
        args.append(status)
        clauses.append(f"status = ${len(args)}")
    where = "WHERE " + " AND ".join(clauses) if clauses else ""
    args.extend([limit, offset])
    sql = f"SELECT * FROM explorations {where} ORDER BY id DESC LIMIT ${len(args) - 1} OFFSET ${len(args)}"
    rows = await pool().fetch(sql, *args)
    return [dict(r) for r in rows]


async def create_exploration(
    *,
    goal: str,
    description: str | None = None,
    status: str = "open",
) -> dict:
    row = await pool().fetchrow(
        "INSERT INTO explorations (goal, description, status, created_at, updated_at) "
        "VALUES ($1, $2, $3, now(), now()) RETURNING *",
        sanitize.text(goal),
        sanitize.text(description),
        status,
    )
    return dict(row)


async def update_exploration(exploration_id: int, **fields: Any) -> dict | None:
    allowed = {"description", "goal", "status", "round_no"}
    sets: list[str] = []
    args: list[Any] = []
    for k, v in fields.items():
        if k not in allowed:
            continue
        args.append(sanitize.value(v))
        sets.append(f"{k} = ${len(args)}")
    if not sets:
        return await get_exploration(exploration_id)
    args.append(exploration_id)
    sets.append("updated_at = now()")
    sql = f"UPDATE explorations SET {', '.join(sets)} WHERE id = ${len(args)} RETURNING *"
    row = await pool().fetchrow(sql, *args)
    return dict(row) if row else None


async def delete_exploration(exploration_id: int) -> bool:
    result = await pool().execute("DELETE FROM explorations WHERE id = $1", exploration_id)
    return result == "DELETE 1"


# --- exploration_nodes ---


async def get_exploration_node(node_id: int) -> dict | None:
    row = await pool().fetchrow("SELECT * FROM exploration_nodes WHERE id = $1", node_id)
    return dict(row) if row else None


async def list_exploration_nodes(
    *,
    exploration_id: int | None = None,
    node_type: str | None = None,
    limit: int = 50,
    offset: int = 0,
) -> list[dict]:
    clauses: list[str] = []
    args: list[Any] = []
    if exploration_id is not None:
        args.append(exploration_id)
        clauses.append(f"exploration_id = ${len(args)}")
    if node_type is not None:
        args.append(node_type)
        clauses.append(f"kind = ${len(args)}")
    where = "WHERE " + " AND ".join(clauses) if clauses else ""
    args.extend([limit, offset])
    sql = f"SELECT * FROM exploration_nodes {where} ORDER BY id LIMIT ${len(args) - 1} OFFSET ${len(args)}"
    rows = await pool().fetch(sql, *args)
    return [dict(r) for r in rows]


async def create_exploration_node(
    *,
    exploration_id: int,
    kind: str,
    payload: dict | None = None,
    priority: int = 0,
    state: str = "",
    origin: str = "",
    owner: str = "",
    blocked_reason: str = "",
    delete_reason: str = "",
    content_version: int = 0,
    cold_since_round: int | None = None,
) -> dict:
    if kind == "fact":
        from deadfall.agent.fact_provenance import normalize_source

        payload = dict(payload or {})
        payload["source"] = normalize_source(payload.get("source", ""))
        payload.pop("origin", None)
    row = await pool().fetchrow(
        "INSERT INTO exploration_nodes "
        "(exploration_id, kind, payload, priority, state, origin, owner, "
        "blocked_reason, delete_reason, content_version, cold_since_round, created_at, updated_at) "
        "VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, now(), now()) RETURNING *",
        exploration_id,
        kind,
        sanitize.json_text(payload) if payload else None,
        priority,
        state,
        sanitize.text(origin),
        sanitize.text(owner),
        sanitize.text(blocked_reason),
        sanitize.text(delete_reason),
        content_version,
        cold_since_round,
    )
    from deadfall.notify.events import emit_exploration_broadcast

    await emit_exploration_broadcast(
        pool(),
        exploration_id=exploration_id,
        node_id=row["id"],
        node_kind=kind,
        state=state,
        payload=payload,
        origin=origin,
    )
    return dict(row)


async def update_exploration_node(node_id: int, **fields: Any) -> dict | None:
    if "payload" in fields:
        existing = await get_exploration_node(node_id)
        if existing and fields.get("kind", existing["kind"]) == "fact":
            from deadfall.agent.fact_provenance import normalize_source

            data = fields["payload"]
            data = json.loads(data) if isinstance(data, str) else dict(data or {})
            data["source"] = normalize_source(data.get("source", ""))
            data.pop("origin", None)
            fields["payload"] = data
    allowed = {
        "kind",
        "payload",
        "priority",
        "state",
        "origin",
        "owner",
        "blocked_reason",
        "delete_reason",
        "content_version",
        "cold_since_round",
    }
    sets: list[str] = []
    args: list[Any] = []
    for k, v in fields.items():
        if k not in allowed:
            continue
        if k == "payload" and v is not None:
            v = sanitize.json_text(v)
        args.append(sanitize.value(v))
        sets.append(f"{k} = ${len(args)}")
    if not sets:
        return await get_exploration_node(node_id)
    args.append(node_id)
    sql = f"UPDATE exploration_nodes SET {', '.join(sets)} WHERE id = ${len(args)} RETURNING *"
    row = await pool().fetchrow(sql, *args)
    return dict(row) if row else None


async def delete_exploration_node(node_id: int) -> bool:
    result = await pool().execute("DELETE FROM exploration_nodes WHERE id = $1", node_id)
    return result == "DELETE 1"


# Edges and anchors use the source schema's composite primary keys.
from deadfall.db.records import composite_get, composite_delete, composite_update, insert, select, update


async def get_exploration_edge(exploration_id, src, dst, rel):
    return await composite_get(
        "exploration_edges", dict(exploration_id=exploration_id, src_id=src, dst_id=dst, rel=rel)
    )


async def create_exploration_edge(*, exploration_id, source_node_id, target_node_id, edge_type="spawns"):
    return await insert(
        "exploration_edges",
        dict(exploration_id=exploration_id, src_id=source_node_id, dst_id=target_node_id, rel=edge_type),
    )


async def list_exploration_edges(*, limit=50, offset=0, **filters):
    aliases = {"source_node_id": "src_id", "target_node_id": "dst_id", "edge_type": "rel"}
    return await select(
        "exploration_edges",
        filters={aliases.get(k, k): v for k, v in filters.items()},
        limit=limit,
        offset=offset,
        order_by="src_id",
    )


async def update_exploration_edge(exploration_id, src, dst, rel, **fields):
    return await composite_update(
        "exploration_edges", dict(exploration_id=exploration_id, src_id=src, dst_id=dst, rel=rel), fields
    )


async def delete_exploration_edge(exploration_id, src, dst, rel):
    return await composite_delete(
        "exploration_edges", dict(exploration_id=exploration_id, src_id=src, dst_id=dst, rel=rel)
    )


async def get_exploration_anchor(node_id, asset_id):
    return await composite_get("exploration_anchors", dict(node_id=node_id, asset_id=asset_id))


async def create_exploration_anchor(*, node_id, asset_id):
    return await insert("exploration_anchors", dict(node_id=node_id, asset_id=asset_id))


async def list_exploration_anchors(*, node_id=None, exploration_id=None, limit=50, offset=0):
    rows = await pool().fetch(
        "SELECT a.* FROM exploration_anchors a JOIN exploration_nodes n ON n.id=a.node_id WHERE ($1::bigint IS NULL OR n.exploration_id=$1) AND ($2::bigint IS NULL OR a.node_id=$2) ORDER BY a.node_id,a.asset_id LIMIT $3 OFFSET $4",
        exploration_id,
        node_id,
        limit,
        offset,
    )
    return [dict(r) for r in rows]


async def update_exploration_anchor(node_id, asset_id, **fields):
    return await composite_update("exploration_anchors", dict(node_id=node_id, asset_id=asset_id), fields)


async def delete_exploration_anchor(node_id, asset_id):
    return await composite_delete("exploration_anchors", dict(node_id=node_id, asset_id=asset_id))


async def get_task_constraint(constraint_id):
    from deadfall.db.records import get

    return await get("task_constraints", constraint_id)


async def list_task_constraints(*, task_id=None, constraint_type=None, limit=50, offset=0):
    eid = await pool().fetchval("SELECT exploration_id FROM tasks WHERE id=$1", task_id) if task_id else None
    return await select(
        "task_constraints", filters={"exploration_id": eid, "kind": constraint_type}, limit=limit, offset=offset
    )


async def create_task_constraint(*, task_id, constraint_type, value):
    eid = await pool().fetchval("SELECT exploration_id FROM tasks WHERE id=$1", task_id)
    return await insert("task_constraints", dict(exploration_id=eid, kind=constraint_type, text=value, origin="human"))


async def update_task_constraint(constraint_id, **fields):
    aliases = {"constraint_type": "kind", "value": "text"}
    return await update("task_constraints", constraint_id, {aliases.get(k, k): v for k, v in fields.items()})


async def delete_task_constraint(constraint_id):
    from deadfall.db.records import delete

    return await delete("task_constraints", constraint_id)
