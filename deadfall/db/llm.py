from __future__ import annotations

from deadfall.db.connection import pool


async def get_llm_profile(profile_id: int) -> dict | None:
    row = await pool().fetchrow("SELECT * FROM llm_profiles WHERE id = $1", profile_id)
    return dict(row) if row else None


async def list_llm_profiles(*, limit: int = 50, offset: int = 0) -> list[dict]:
    rows = await pool().fetch(
        "SELECT * FROM llm_profiles ORDER BY id LIMIT $1 OFFSET $2",
        limit,
        offset,
    )
    return [dict(r) for r in rows]


async def create_llm_profile(
    *, name: str, format: str, model: str, base_url: str | None = None, api_key: str | None = None
) -> dict:
    row = await pool().fetchrow(
        """INSERT INTO llm_profiles (name, format, model, base_url, api_key)
           VALUES ($1, $2, $3, $4, $5)
           RETURNING *""",
        name,
        format,
        model,
        base_url,
        api_key,
    )
    return dict(row)


async def update_llm_profile(
    profile_id: int,
    *,
    name: str | None = None,
    format: str | None = None,
    model: str | None = None,
    base_url: str | None = None,
    api_key: str | None = None,
) -> dict | None:
    current = await get_llm_profile(profile_id)
    if current is None:
        return None
    row = await pool().fetchrow(
        """UPDATE llm_profiles
           SET name = $2, format = $3, model = $4, base_url = $5, api_key = $6, updated_at = now()
           WHERE id = $1 RETURNING *""",
        profile_id,
        name if name is not None else current["name"],
        format if format is not None else current["format"],
        model if model is not None else current["model"],
        base_url if base_url is not None else current["base_url"],
        api_key if api_key is not None else current["api_key"],
    )
    return dict(row) if row else None


async def delete_llm_profile(profile_id: int) -> bool:
    """Lock references before the profile, retrying references committed during the scan."""
    import asyncio
    task_filter = "t.llm_profile_id=$1 OR t.active_llm_profile_id=$1 OR EXISTS (SELECT 1 FROM task_llm_profiles x WHERE x.task_id=t.id AND x.profile_id=$1)"
    async with asyncio.timeout(15):
        for attempt in range(8):
            async with pool().acquire() as conn, conn.transaction():
                tasks = await conn.fetch(f"SELECT t.id FROM tasks t WHERE {task_filter} ORDER BY t.id FOR UPDATE OF t", profile_id)
                agents = await conn.fetch("SELECT id FROM agents WHERE llm_profile_id=$1 ORDER BY id FOR UPDATE", profile_id)
                conversations = await conn.fetch("SELECT id FROM conversations WHERE llm_profile_id=$1 ORDER BY id FOR UPDATE", profile_id)
                profile = await conn.fetchrow("SELECT is_default FROM llm_profiles WHERE id=$1 FOR UPDATE", profile_id)
                if not profile:
                    return False
                if profile["is_default"]:
                    raise ValueError("cannot delete the active LLM profile; activate another profile first")
                locked = {(kind,row["id"]) for kind, rows in (("task",tasks),("agent",agents),("conversation",conversations)) for row in rows}
                references = await conn.fetch(f"SELECT 'task' AS kind,t.id FROM tasks t WHERE {task_filter} UNION ALL SELECT 'agent',id FROM agents WHERE llm_profile_id=$1 UNION ALL SELECT 'conversation',id FROM conversations WHERE llm_profile_id=$1", profile_id)
                if any((row["kind"],row["id"]) not in locked for row in references):
                    # No mutation yet; leaving the transaction releases profile lock before rescanning.
                    continue
                affected = await conn.fetch("SELECT x.task_id,x.position,t.active_llm_profile_id=$1 AS active FROM task_llm_profiles x JOIN tasks t ON t.id=x.task_id WHERE x.profile_id=$1 ORDER BY x.task_id", profile_id)
                await conn.execute("DELETE FROM llm_profiles WHERE id=$1", profile_id)
                for task in affected:
                    if not task["active"]:
                        await conn.execute("UPDATE tasks SET llm_chain_revision=llm_chain_revision+1 WHERE id=$1", task["task_id"])
                        continue
                    successor = await conn.fetchval("SELECT profile_id FROM task_llm_profiles WHERE task_id=$1 AND position>$2 AND status='ready' ORDER BY position LIMIT 1",task["task_id"],task["position"])
                    if successor is None:
                        await conn.execute("DELETE FROM task_llm_profiles WHERE task_id=$1",task["task_id"])
                    await conn.execute("UPDATE tasks SET active_llm_profile_id=$2,llm_profile_id=$2,llm_chain_revision=llm_chain_revision+1 WHERE id=$1",task["task_id"],successor)
                return True
    raise ValueError("LLM profile references changed while deleting; retry the request")


# --- llm_profile_health ---


async def get_llm_profile_health(profile_id: int) -> dict | None:
    row = await pool().fetchrow("SELECT * FROM llm_profile_health WHERE profile_id = $1", profile_id)
    return dict(row) if row else None


async def list_llm_profile_health(*, limit: int = 50, offset: int = 0) -> list[dict]:
    rows = await pool().fetch(
        "SELECT * FROM llm_profile_health ORDER BY last_at DESC LIMIT $1 OFFSET $2",
        limit,
        offset,
    )
    return [dict(r) for r in rows]


async def create_llm_profile_health(*, profile_id: int, fails: int = 0, trips: int = 0, last_error: str = "") -> dict:
    row = await pool().fetchrow(
        """INSERT INTO llm_profile_health (profile_id, fails, trips, last_error)
           VALUES ($1, $2, $3, $4)
           ON CONFLICT (profile_id) DO UPDATE SET fails = $2, trips = $3, last_error = $4, last_at = now()
           RETURNING *""",
        profile_id,
        fails,
        trips,
        last_error,
    )
    return dict(row)


async def update_llm_profile_health(
    profile_id: int,
    *,
    fails: int | None = None,
    trips: int | None = None,
    last_error: str | None = None,
    open_until: object | None = None,
) -> dict | None:
    sets = []
    args: list[object] = []
    idx = 1
    for col, val in [("fails", fails), ("trips", trips), ("last_error", last_error), ("open_until", open_until)]:
        if val is not None:
            sets.append(f"{col} = ${idx}")
            args.append(val)
            idx += 1
    if not sets:
        return await get_llm_profile_health(profile_id)
    sets.append("last_at = now()")
    args.append(profile_id)
    sql = f"UPDATE llm_profile_health SET {', '.join(sets)} WHERE profile_id = ${idx} RETURNING *"
    row = await pool().fetchrow(sql, *args)
    return dict(row) if row else None


async def delete_llm_profile_health(profile_id: int) -> bool:
    result = await pool().execute("DELETE FROM llm_profile_health WHERE profile_id = $1", profile_id)
    return result == "DELETE 1"


# --- task_llm_profiles ---


async def get_task_llm_profile(task_id: int, profile_id: int) -> dict | None:
    row = await pool().fetchrow(
        "SELECT * FROM task_llm_profiles WHERE task_id = $1 AND profile_id = $2",
        task_id,
        profile_id,
    )
    return dict(row) if row else None


async def list_task_llm_profiles(
    *, task_id: int | None = None, profile_id: int | None = None, limit: int = 50, offset: int = 0
) -> list[dict]:
    if task_id is not None:
        rows = await pool().fetch(
            "SELECT * FROM task_llm_profiles WHERE task_id = $1 ORDER BY position LIMIT $2 OFFSET $3",
            task_id,
            limit,
            offset,
        )
    elif profile_id is not None:
        rows = await pool().fetch(
            "SELECT * FROM task_llm_profiles WHERE profile_id = $1 ORDER BY position LIMIT $2 OFFSET $3",
            profile_id,
            limit,
            offset,
        )
    else:
        rows = await pool().fetch(
            "SELECT * FROM task_llm_profiles ORDER BY position LIMIT $1 OFFSET $2",
            limit,
            offset,
        )
    return [dict(r) for r in rows]


async def create_task_llm_profile(*, task_id: int, profile_id: int, position: int) -> dict:
    row = await pool().fetchrow(
        """INSERT INTO task_llm_profiles (task_id, profile_id, position)
           VALUES ($1, $2, $3)
           RETURNING *""",
        task_id,
        profile_id,
        position,
    )
    return dict(row)


async def update_task_llm_profile(
    task_id: int, profile_id: int, *, position: int | None = None, status: str | None = None
) -> dict | None:
    sets = []
    args: list[object] = []
    idx = 1
    for col, val in [("position", position), ("status", status)]:
        if val is not None:
            sets.append(f"{col} = ${idx}")
            args.append(val)
            idx += 1
    if not sets:
        return await get_task_llm_profile(task_id, profile_id)
    sets.append("updated_at = now()")
    args.extend([task_id, profile_id])
    sql = (
        f"UPDATE task_llm_profiles SET {', '.join(sets)} WHERE task_id = ${idx} AND profile_id = ${idx + 1} RETURNING *"
    )
    row = await pool().fetchrow(sql, *args)
    return dict(row) if row else None


async def delete_task_llm_profile(task_id: int, profile_id: int) -> bool:
    result = await pool().execute(
        "DELETE FROM task_llm_profiles WHERE task_id = $1 AND profile_id = $2",
        task_id,
        profile_id,
    )
    return result == "DELETE 1"
