from __future__ import annotations

from deadfall.db.connection import pool


# --- agents ---


async def get_agent(agent_id: int) -> dict | None:
    row = await pool().fetchrow("SELECT * FROM agents WHERE id = $1", agent_id)
    return dict(row) if row else None


async def list_agents(
    *, role: str | None = None, enabled: bool | None = None, limit: int = 50, offset: int = 0
) -> list[dict]:
    conditions: list[str] = []
    params: list = []
    idx = 1
    if role is not None:
        conditions.append(f"role = ${idx}")
        params.append(role)
        idx += 1
    if enabled is not None:
        conditions.append(f"enabled = ${idx}")
        params.append(enabled)
        idx += 1
    where = ("WHERE " + " AND ".join(conditions)) if conditions else ""
    params.extend([limit, offset])
    rows = await pool().fetch(
        f"SELECT * FROM agents {where} ORDER BY id LIMIT ${idx} OFFSET ${idx + 1}",
        *params,
    )
    return [dict(r) for r in rows]


async def create_agent(*, key: str, name: str, role: str, description: str = "", enabled: bool = True) -> dict:
    row = await pool().fetchrow(
        """INSERT INTO agents (key, name, role, description, enabled)
           VALUES ($1, $2, $3, $4, $5)
           RETURNING *""",
        key,
        name,
        role,
        description,
        enabled,
    )
    return dict(row)


async def update_agent(
    agent_id: int,
    *,
    name: str | None = None,
    description: str | None = None,
    role: str | None = None,
    enabled: bool | None = None,
) -> dict | None:
    current = await get_agent(agent_id)
    if current is None:
        return None
    row = await pool().fetchrow(
        """UPDATE agents
           SET name = $2, description = $3, role = $4, enabled = $5, updated_at = now()
           WHERE id = $1 RETURNING *""",
        agent_id,
        name if name is not None else current["name"],
        description if description is not None else current["description"],
        role if role is not None else current["role"],
        enabled if enabled is not None else current["enabled"],
    )
    return dict(row) if row else None


async def delete_agent(agent_id: int) -> bool:
    result = await pool().execute("DELETE FROM agents WHERE id = $1", agent_id)
    return result == "DELETE 1"


# --- agent_prompts ---


async def get_agent_prompt(prompt_id: int) -> dict | None:
    row = await pool().fetchrow("SELECT * FROM agent_prompts WHERE id = $1", prompt_id)
    return dict(row) if row else None


async def list_agent_prompts(*, agent_id: int | None = None, limit: int = 50, offset: int = 0) -> list[dict]:
    if agent_id is not None:
        rows = await pool().fetch(
            "SELECT * FROM agent_prompts WHERE agent_id = $1 ORDER BY id LIMIT $2 OFFSET $3",
            agent_id,
            limit,
            offset,
        )
    else:
        rows = await pool().fetch(
            "SELECT * FROM agent_prompts ORDER BY id LIMIT $1 OFFSET $2",
            limit,
            offset,
        )
    return [dict(r) for r in rows]


async def create_agent_prompt(*, agent_id: int, version: int, template_text: str, note: str | None = None) -> dict:
    row = await pool().fetchrow(
        """INSERT INTO agent_prompts (agent_id, version, template_text, note)
           VALUES ($1, $2, $3, $4)
           RETURNING *""",
        agent_id,
        version,
        template_text,
        note,
    )
    return dict(row)


async def update_agent_prompt(
    prompt_id: int, *, template_text: str | None = None, note: str | None = None
) -> dict | None:
    current = await get_agent_prompt(prompt_id)
    if current is None:
        return None
    row = await pool().fetchrow(
        """UPDATE agent_prompts SET template_text = $2, note = $3 WHERE id = $1 RETURNING *""",
        prompt_id,
        template_text if template_text is not None else current["template_text"],
        note if note is not None else current["note"],
    )
    return dict(row) if row else None


async def delete_agent_prompt(prompt_id: int) -> bool:
    result = await pool().execute("DELETE FROM agent_prompts WHERE id = $1", prompt_id)
    return result == "DELETE 1"


# --- agent_prompt_vars ---


async def get_agent_prompt_var(var_id: int) -> dict | None:
    row = await pool().fetchrow("SELECT * FROM agent_prompt_vars WHERE id = $1", var_id)
    return dict(row) if row else None


async def list_agent_prompt_vars(*, agent_id: int | None = None, limit: int = 50, offset: int = 0) -> list[dict]:
    if agent_id is not None:
        rows = await pool().fetch(
            "SELECT * FROM agent_prompt_vars WHERE agent_id = $1 ORDER BY id LIMIT $2 OFFSET $3",
            agent_id,
            limit,
            offset,
        )
    else:
        rows = await pool().fetch(
            "SELECT * FROM agent_prompt_vars ORDER BY id LIMIT $1 OFFSET $2",
            limit,
            offset,
        )
    return [dict(r) for r in rows]


async def create_agent_prompt_var(
    *, agent_id: int, var_name: str, description: str | None = None, example: str | None = None, source: str = "runtime"
) -> dict:
    row = await pool().fetchrow(
        """INSERT INTO agent_prompt_vars (agent_id, var_name, description, example, source)
           VALUES ($1, $2, $3, $4, $5)
           RETURNING *""",
        agent_id,
        var_name,
        description,
        example,
        source,
    )
    return dict(row)


async def update_agent_prompt_var(
    var_id: int, *, description: str | None = None, example: str | None = None
) -> dict | None:
    current = await get_agent_prompt_var(var_id)
    if current is None:
        return None
    row = await pool().fetchrow(
        """UPDATE agent_prompt_vars SET description = $2, example = $3 WHERE id = $1 RETURNING *""",
        var_id,
        description if description is not None else current["description"],
        example if example is not None else current["example"],
    )
    return dict(row) if row else None


async def delete_agent_prompt_var(var_id: int) -> bool:
    result = await pool().execute("DELETE FROM agent_prompt_vars WHERE id = $1", var_id)
    return result == "DELETE 1"


# --- agent_triggers ---


async def get_agent_trigger(trigger_id: int) -> dict | None:
    row = await pool().fetchrow("SELECT * FROM agent_triggers WHERE id = $1", trigger_id)
    return dict(row) if row else None


async def list_agent_triggers(
    *, agent_key: str | None = None, enabled: bool | None = None, limit: int = 50, offset: int = 0
) -> list[dict]:
    conditions: list[str] = []
    params: list = []
    idx = 1
    if agent_key is not None:
        conditions.append(f"agent_key = ${idx}")
        params.append(agent_key)
        idx += 1
    if enabled is not None:
        conditions.append(f"enabled = ${idx}")
        params.append(enabled)
        idx += 1
    where = ("WHERE " + " AND ".join(conditions)) if conditions else ""
    params.extend([limit, offset])
    rows = await pool().fetch(
        f"SELECT * FROM agent_triggers {where} ORDER BY id LIMIT ${idx} OFFSET ${idx + 1}",
        *params,
    )
    return [dict(r) for r in rows]


async def create_agent_trigger(
    *, agent_key: str, enabled: bool = True, interval_sec: int = 0, on_finding: bool = False
) -> dict:
    row = await pool().fetchrow(
        """INSERT INTO agent_triggers (agent_key, enabled, interval_sec, on_finding)
           VALUES ($1, $2, $3, $4)
           RETURNING *""",
        agent_key,
        enabled,
        interval_sec,
        on_finding,
    )
    return dict(row)


async def update_agent_trigger(
    trigger_id: int, *, enabled: bool | None = None, interval_sec: int | None = None, on_finding: bool | None = None
) -> dict | None:
    sets = []
    args: list[object] = []
    idx = 1
    for col, val in [("enabled", enabled), ("interval_sec", interval_sec), ("on_finding", on_finding)]:
        if val is not None:
            sets.append(f"{col} = ${idx}")
            args.append(val)
            idx += 1
    if not sets:
        return await get_agent_trigger(trigger_id)
    sets.append("updated_at = now()")
    args.append(trigger_id)
    sql = f"UPDATE agent_triggers SET {', '.join(sets)} WHERE id = ${idx} RETURNING *"
    row = await pool().fetchrow(sql, *args)
    return dict(row) if row else None


async def delete_agent_trigger(trigger_id: int) -> bool:
    result = await pool().execute("DELETE FROM agent_triggers WHERE id = $1", trigger_id)
    return result == "DELETE 1"


# --- agent_visibility ---


async def get_agent_visibility(
    agent_id: int, resource_kind: str, resource_id: int, mcp_tool_name: str = ""
) -> dict | None:
    row = await pool().fetchrow(
        "SELECT * FROM agent_visibility WHERE agent_id = $1 AND resource_kind = $2 AND resource_id = $3 AND mcp_tool_name = $4",
        agent_id,
        resource_kind,
        resource_id,
        mcp_tool_name,
    )
    return dict(row) if row else None


async def list_agent_visibility(*, agent_id: int | None = None, limit: int = 50, offset: int = 0) -> list[dict]:
    if agent_id is not None:
        rows = await pool().fetch(
            "SELECT * FROM agent_visibility WHERE agent_id = $1 ORDER BY agent_id LIMIT $2 OFFSET $3",
            agent_id,
            limit,
            offset,
        )
    else:
        rows = await pool().fetch(
            "SELECT * FROM agent_visibility ORDER BY agent_id LIMIT $1 OFFSET $2",
            limit,
            offset,
        )
    return [dict(r) for r in rows]


async def create_agent_visibility(
    *, agent_id: int, resource_kind: str, resource_id: int, mcp_tool_name: str = "", enabled: bool = True
) -> dict:
    row = await pool().fetchrow(
        """INSERT INTO agent_visibility (agent_id, resource_kind, resource_id, mcp_tool_name, enabled)
           VALUES ($1, $2, $3, $4, $5)
           ON CONFLICT (agent_id, resource_kind, resource_id, mcp_tool_name)
           DO UPDATE SET enabled = $5
           RETURNING *""",
        agent_id,
        resource_kind,
        resource_id,
        mcp_tool_name,
        enabled,
    )
    return dict(row)


async def update_agent_visibility(
    agent_id: int, resource_kind: str, resource_id: int, mcp_tool_name: str = "", *, enabled: bool | None = None
) -> dict | None:
    if enabled is None:
        return await get_agent_visibility(agent_id, resource_kind, resource_id, mcp_tool_name)
    row = await pool().fetchrow(
        """UPDATE agent_visibility SET enabled = $5
           WHERE agent_id = $1 AND resource_kind = $2 AND resource_id = $3 AND mcp_tool_name = $4
           RETURNING *""",
        agent_id,
        resource_kind,
        resource_id,
        mcp_tool_name,
        enabled,
    )
    return dict(row) if row else None


async def delete_agent_visibility(agent_id: int, resource_kind: str, resource_id: int, mcp_tool_name: str = "") -> bool:
    result = await pool().execute(
        "DELETE FROM agent_visibility WHERE agent_id = $1 AND resource_kind = $2 AND resource_id = $3 AND mcp_tool_name = $4",
        agent_id,
        resource_kind,
        resource_id,
        mcp_tool_name,
    )
    return result == "DELETE 1"


# --- agent_skill_visibility ---


async def get_agent_skill_visibility(agent_id: int, skill_name: str) -> dict | None:
    row = await pool().fetchrow(
        "SELECT * FROM agent_skill_visibility WHERE agent_id = $1 AND skill_name = $2",
        agent_id,
        skill_name,
    )
    return dict(row) if row else None


async def list_agent_skill_visibility(*, agent_id: int | None = None, limit: int = 50, offset: int = 0) -> list[dict]:
    if agent_id is not None:
        rows = await pool().fetch(
            "SELECT * FROM agent_skill_visibility WHERE agent_id = $1 ORDER BY agent_id LIMIT $2 OFFSET $3",
            agent_id,
            limit,
            offset,
        )
    else:
        rows = await pool().fetch(
            "SELECT * FROM agent_skill_visibility ORDER BY agent_id LIMIT $1 OFFSET $2",
            limit,
            offset,
        )
    return [dict(r) for r in rows]


async def create_agent_skill_visibility(*, agent_id: int, skill_name: str, enabled: bool = True) -> dict:
    row = await pool().fetchrow(
        """INSERT INTO agent_skill_visibility (agent_id, skill_name, enabled)
           VALUES ($1, $2, $3)
           ON CONFLICT (agent_id, skill_name)
           DO UPDATE SET enabled = $3
           RETURNING *""",
        agent_id,
        skill_name,
        enabled,
    )
    return dict(row)


async def update_agent_skill_visibility(agent_id: int, skill_name: str, *, enabled: bool | None = None) -> dict | None:
    if enabled is None:
        return await get_agent_skill_visibility(agent_id, skill_name)
    row = await pool().fetchrow(
        """UPDATE agent_skill_visibility SET enabled = $3
           WHERE agent_id = $1 AND skill_name = $2
           RETURNING *""",
        agent_id,
        skill_name,
        enabled,
    )
    return dict(row) if row else None


async def delete_agent_skill_visibility(agent_id: int, skill_name: str) -> bool:
    result = await pool().execute(
        "DELETE FROM agent_skill_visibility WHERE agent_id = $1 AND skill_name = $2",
        agent_id,
        skill_name,
    )
    return result == "DELETE 1"
