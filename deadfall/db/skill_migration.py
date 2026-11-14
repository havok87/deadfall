"""Idempotent upgrade of skill contracts, preserving custom prompt text."""

from __future__ import annotations

from deadfall.agent.skill_instructions import append_contract


async def migrate(db) -> None:
    await db.execute(
        "INSERT INTO settings(key,value) VALUES('skill_policy_mode','\"shadow\"') ON CONFLICT(key) DO NOTHING"
    )
    for role in ("planner", "worker"):
        row = await db.fetchrow(
            "SELECT a.id,p.template_text,p.note FROM agents a JOIN agent_prompts p ON p.id=a.current_prompt_id "
            "WHERE a.key=$1 FOR UPDATE OF a",
            role,
        )
        if not row:
            continue
        revised = append_contract(row["template_text"], role)
        if revised == row["template_text"]:
            continue
        version = await db.fetchval("SELECT coalesce(max(version),0)+1 FROM agent_prompts WHERE agent_id=$1", row["id"])
        ident = await db.fetchval(
            "INSERT INTO agent_prompts(agent_id,version,template_text,note) VALUES($1,$2,$3,$4) RETURNING id",
            row["id"],
            version,
            revised,
            "Intent skill contract v1; operator instructions preserved",
        )
        await db.execute("UPDATE agents SET current_prompt_id=$1 WHERE id=$2", ident, row["id"])
        # This reserved sentinel was written by the old recommended-config script.
        # Only repair its known generated configuration, never a custom allowlist.
        if row["note"] == "recommended C10 orchestration":
            names = await db.fetch(
                "SELECT skill_name FROM agent_skill_visibility WHERE agent_id=$1 AND enabled",
                row["id"],
            )
            if [r["skill_name"] for r in names] == ["__disabled__"]:
                await db.execute(
                    "DELETE FROM agent_skill_visibility WHERE agent_id=$1 AND skill_name='__disabled__'",
                    row["id"],
                )
    await db.execute(
        """UPDATE exploration_nodes
        SET payload='{"required_skills":[],"skill_rationale":"","no_skill_reason":""}'::jsonb || payload
        WHERE kind='intent' AND NOT (payload ?& ARRAY['required_skills','skill_rationale','no_skill_reason'])"""
    )
