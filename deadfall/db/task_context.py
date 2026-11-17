from __future__ import annotations

from typing import Any

from deadfall.db.connection import pool


async def get_task_constraints(exploration_id: int) -> list[dict]:
    rows = await pool().fetch(
        "SELECT kind, text, origin FROM task_constraints WHERE exploration_id = $1 ORDER BY id",
        exploration_id,
    )
    return [dict(r) for r in rows]


async def get_task_scope_summary(task_id: int) -> list[dict]:
    rows = await pool().fetch(
        "SELECT kind, domain, net::text AS net, company_id, value, source "
        "FROM task_scope WHERE task_id = $1 ORDER BY id",
        task_id,
    )
    return [dict(r) for r in rows]


async def get_task_credentials(task_id: int, *, redact: bool = False) -> list[dict]:
    rows = await pool().fetch(
        "SELECT domain, username, password, source, note FROM task_credentials WHERE task_id = $1 ORDER BY id",
        task_id,
    )
    results: list[dict] = []
    for r in rows:
        d = dict(r)
        pw = d.get("password", "")
        if pw and redact:
            d["password"] = pw[:2] + "***" + pw[-1:] if len(pw) > 3 else "***"
        results.append(d)
    return results


async def get_exploration_state(exploration_id: int) -> dict[str, Any]:
    db = pool()

    goals = await db.fetch(
        "SELECT payload->>'text' AS text, state FROM exploration_nodes "
        "WHERE exploration_id = $1 AND kind = 'goal' ORDER BY id",
        exploration_id,
    )
    intents = await db.fetch(
        "SELECT id,coalesce(payload->>'summary',payload->>'description',payload->>'text') AS text, state, priority FROM exploration_nodes "
        "WHERE exploration_id = $1 AND kind = 'intent' AND state NOT IN ('done','deleted','exhausted') "
        "ORDER BY priority DESC, id",
        exploration_id,
    )
    facts = await db.fetch(
        "SELECT id,coalesce(payload->>'summary',payload->>'text') AS text, state,origin,"
        "payload->>'confidence' AS confidence,payload->>'source' AS source FROM exploration_nodes "
        "WHERE exploration_id = $1 AND kind = 'fact' AND state = 'confirmed' "
        "ORDER BY id DESC LIMIT 50",
        exploration_id,
    )

    findings_row = await db.fetchrow(
        "SELECT count(*) AS cnt FROM exploration_nodes WHERE exploration_id = $1 AND kind = 'finding'",
        exploration_id,
    )
    assets_row = await db.fetchrow(
        "SELECT count(*) AS cnt FROM assets WHERE task_ids && ARRAY(SELECT id FROM tasks WHERE exploration_id=$1)",
        exploration_id,
    )

    return {
        "goals": [dict(r) for r in goals],
        "intents": [dict(r) for r in intents],
        "facts": [dict(r) for r in facts],
        "findings_count": findings_row["cnt"] if findings_row else 0,
        "assets_count": assets_row["cnt"] if assets_row else 0,
    }


async def get_agent_config(agent_key: str) -> dict[str, Any] | None:
    row = await pool().fetchrow("SELECT * FROM agents WHERE key = $1", agent_key)
    return dict(row) if row else None


async def get_agent_prompt(agent_id: int, prompt_id: int | None) -> str:
    db = pool()
    if prompt_id is not None:
        row = await db.fetchrow(
            "SELECT template_text FROM agent_prompts WHERE id = $1 AND agent_id = $2",
            prompt_id,
            agent_id,
        )
    else:
        row = await db.fetchrow(
            "SELECT template_text FROM agent_prompts WHERE agent_id = $1 ORDER BY version DESC LIMIT 1",
            agent_id,
        )
    return row["template_text"] if row else ""


async def get_agent_prompt_vars(agent_id: int) -> dict[str, str]:
    rows = await pool().fetch(
        "SELECT var_name, example FROM agent_prompt_vars WHERE agent_id = $1",
        agent_id,
    )
    return {r["var_name"]: r["example"] or "" for r in rows}


async def get_agent_visibility(agent_id: int) -> dict[str, Any]:
    db = pool()

    mcp_rows = await db.fetch(
        "SELECT mcp_tool_name FROM agent_visibility WHERE agent_id = $1 AND resource_kind = 'mcp' AND enabled = true",
        agent_id,
    )
    skill_rows = await db.fetch(
        "SELECT skill_name FROM agent_skill_visibility WHERE agent_id = $1 AND enabled = true",
        agent_id,
    )

    return {
        "mcp_tools": [r["mcp_tool_name"] for r in mcp_rows if r["mcp_tool_name"]],
        "skills": [r["skill_name"] for r in skill_rows],
        "skills_configured": bool(await db.fetchval(
            "SELECT skill_visibility_configured OR EXISTS("
            "SELECT 1 FROM agent_skill_visibility WHERE agent_id=$1) FROM agents WHERE id=$1", agent_id)),
    }


def model_chain_state(task, entries):
    """Describe the explicit chain from one consistent caller-provided snapshot."""
    active = task.get("active_llm_profile_id")
    selected = next((row for row in entries if row["profile_id"] == active and row.get("status", "ready") == "ready"), None)
    exhausted = sorted((row for row in entries if row.get("exhausted_at")), key=lambda row: row["exhausted_at"], reverse=True)
    return {"state": "default" if not entries else "ready" if selected else "chain_exhausted",
            "active_profile_id": active if selected else None,
            "revision": task.get("llm_chain_revision", 0),
            "failover_reason": exhausted[0].get("last_error", "") if exhausted else ""}


async def task_chain_snapshot(task_id, connection=None):
    db = connection or pool()
    row = await db.fetchrow("SELECT t.*,coalesce((SELECT jsonb_agg(to_jsonb(x) ORDER BY x.position) FROM task_llm_profiles x WHERE x.task_id=t.id),'[]'::jsonb) AS chain_entries FROM tasks t WHERE t.id=$1", task_id)
    if not row:
        return None, []
    import json
    entries = row["chain_entries"]
    return dict(row), json.loads(entries) if isinstance(entries,str) else entries
