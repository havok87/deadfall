from __future__ import annotations

from deadfall.db.connection import pool


async def direct_sources(exploration_id: int) -> list[dict]:
    """Read live direct relations each time; never expand a source's sources."""
    rows = await pool().fetch(
        "SELECT source.id AS task_id,source.exploration_id "
        "FROM tasks owner JOIN task_relations r ON r.task_id=owner.id "
        "JOIN tasks source ON source.id=r.source_task_id AND source.deleted_at IS NULL "
        "WHERE owner.exploration_id=$1 AND owner.deleted_at IS NULL "
        "ORDER BY r.created_at,source.id",
        exploration_id,
    )
    return [dict(row) for row in rows]


async def record_source(
    node_id: int,
    *,
    agent_key: str = "",
    task_id: int | None = None,
) -> None:
    p = pool()
    await p.execute(
        "UPDATE exploration_nodes SET origin = $2, owner = $3, updated_at = now() WHERE id = $1",
        node_id,
        f"task:{task_id}" if task_id is not None else "",
        agent_key,
    )


async def get_node_provenance(node_id: int) -> dict:
    row = await pool().fetchrow(
        "SELECT origin, owner, created_at FROM exploration_nodes WHERE id = $1",
        node_id,
    )
    return dict(row) if row else {}


async def list_nodes_by_agent(exploration_id: int, agent_key: str) -> list[dict]:
    rows = await pool().fetch(
        "SELECT * FROM exploration_nodes WHERE exploration_id = $1 AND owner = $2 ORDER BY id",
        exploration_id,
        agent_key,
    )
    return [dict(r) for r in rows]
