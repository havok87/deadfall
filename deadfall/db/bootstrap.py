from __future__ import annotations

import json
from pathlib import Path
from deadfall.db.connection import pool

_PROMPTS = {
    "goals": "Turn the task objective into concrete, verifiable goals. Respect the task scope and constraints.",
    "planner": (
        "Plan concrete steps toward the task's goals. Use the exploration graph and existing facts; "
        "avoid repeating completed work. Preserve scope and record evidence."
    ),
    "worker": (
        "Execute the assigned security-testing intent within the supplied task scope and constraints. "
        "Use tools to gather evidence. Record discovered assets with insert_asset and supported findings "
        "with insert_finding. Do not claim a finding without evidence."
    ),
    "main": "Help the operator manage this task, inspect its evidence and answer questions using the available tools.",
    "assistant": "Help the user with their security research using available tools and the supplied context.",
}


async def ensure_defaults() -> None:
    """Seed a new install, preserving every existing agent and prompt."""
    async with pool().acquire() as db, db.transaction():
        await db.execute("SELECT pg_advisory_xact_lock(hashtextextended('deadfall-builtin-seeds',0))")
        upgrade_schemas = not await db.fetchval(
            "SELECT 1 FROM settings WHERE key='repair.review3.tool_schema.v1'"
        ) or not await db.fetchval("SELECT 1 FROM settings WHERE key='repair.intent_skill_schema.v1'") or not await db.fetchval(
            "SELECT 1 FROM settings WHERE key='repair.artex_parity_schema.v1'"
        )
        seeds = json.loads((Path(__file__).parents[1] / "resources/prompts.json").read_text())
        prompts = {**seeds, "main": seeds["mainagent"]}
        from deadfall.agent.defaults import AGENTS, VARIABLES

        for key, prompt in prompts.items():
            role = (
                key if key in ("goals", "planner", "worker", "main") else "main" if key == "mainagent" else "assistant"
            )
            agent_id = await db.fetchval(
                "INSERT INTO agents(key,name,role,max_turns) VALUES($1,$2,$3,50) "
                "ON CONFLICT(key) DO NOTHING RETURNING id",
                key,
                key.title(),
                role,
            )
            if agent_id is not None:
                prompt_id = await db.fetchval(
                    "INSERT INTO agent_prompts(agent_id,version,template_text,note) "
                    "VALUES($1,1,$2,'Initial built-in prompt') RETURNING id",
                    agent_id, prompt,
                )
                await db.execute("UPDATE agents SET current_prompt_id=$1 WHERE id=$2", prompt_id, agent_id)
            else:
                agent_id = await db.fetchval("SELECT id FROM agents WHERE key=$1", key)
                # Upgrade only the original abbreviated seed, never an operator's version.
                old = await db.fetchrow(
                    "SELECT p.* FROM agent_prompts p JOIN agents a ON a.current_prompt_id=p.id WHERE a.id=$1",
                    agent_id,
                )
                if old and old["version"] == 1 and old["note"] == "Initial built-in prompt" and (
                    old["template_text"] == _PROMPTS.get(key) and old["template_text"] != prompt
                ):
                    prompt_id = await db.fetchval(
                        "INSERT INTO agent_prompts(agent_id,version,template_text,note) "
                        "VALUES($1,2,$2,'Restore complete built-in prompt') RETURNING id", agent_id, prompt,
                    )
                    await db.execute("UPDATE agents SET current_prompt_id=$1 WHERE id=$2", prompt_id, agent_id)
            name, description = AGENTS[key]
            await db.execute(
                """UPDATE agents SET name=CASE WHEN name=$2 THEN $3 ELSE name END,
                description=CASE WHEN coalesce(description,'')='' THEN $4 ELSE description END WHERE id=$1""",
                agent_id, key.title(), name, description,
            )
            for name, description, example, source in VARIABLES.get(key, []):
                await db.execute(
                    """INSERT INTO agent_prompt_vars(agent_id,var_name,description,example,source)
                    VALUES($1,$2,$3,$4,$5) ON CONFLICT(agent_id,var_name) DO UPDATE SET
                    description=EXCLUDED.description,example=EXCLUDED.example,source=EXCLUDED.source""",
                    agent_id, name, description, example, source,
                )

        from deadfall.agent.tools import build_default_registry
        from deadfall.agent.domain_tools import DEFAULT_BINDINGS
        from deadfall.agent.orchestration_tools import build_tools, DEFAULT_BINDINGS as ORCHESTRATION_BINDINGS
        from deadfall.agent.platform_tools import build_tools as platform_tools, DEFAULT_BINDINGS as PLATFORM_BINDINGS
        from deadfall.agent.finding_tools import tools as finding_tools

        bindings = {**DEFAULT_BINDINGS, **ORCHESTRATION_BINDINGS, **PLATFORM_BINDINGS,
                    "get_finding_retest_context": ["retester"], "record_finding_retest_result": ["retester"]}
        retest_tools = [t for t in finding_tools() if t.name != "update_finding_report"]
        for tool in [*build_default_registry(exploration_id="0").all(), *build_tools(), *platform_tools(), *retest_tools]:
            agents = list(bindings.get(tool.name, prompts))
            if "mainagent" in agents and "main" not in agents:
                agents.append("main")
            await db.execute(
                "INSERT INTO tools(key,description,schema,agents,system) VALUES($1,$2,$3::jsonb,$4::jsonb,true) ON CONFLICT(key) DO NOTHING",
                tool.name,
                tool.description,
                json.dumps(tool.input_schema),
                json.dumps(agents),
            )
            await db.execute(
                "UPDATE tools SET schema=jsonb_set(schema,'{required}',$2::jsonb) "
                "WHERE key=$1 AND system AND schema->'required'='[\"\"]'::jsonb",
                tool.name, json.dumps(tool.input_schema.get("required", [])),
            )
            if upgrade_schemas:
                existing = await db.fetchval("SELECT schema FROM tools WHERE key=$1 AND system", tool.name)
                if existing is not None:
                    current_schema = json.loads(existing) if isinstance(existing, str) else existing

                    def add_missing(current, seed):
                        merged = dict(current)
                        for key, value in seed.items():
                            if key not in merged:
                                merged[key] = value
                            elif isinstance(value, dict) and isinstance(merged[key], dict):
                                merged[key] = add_missing(merged[key], value)
                        return merged

                    await db.execute(
                        "UPDATE tools SET schema=$2::jsonb WHERE key=$1",
                        tool.name, json.dumps(add_missing(current_schema, tool.input_schema)),
                    )
        if upgrade_schemas:
            await db.execute(
                "INSERT INTO settings(key,value) VALUES('repair.review3.tool_schema.v1','true'),"
                "('repair.intent_skill_schema.v1','true'),('repair.artex_parity_schema.v1','true') "
                "ON CONFLICT(key) DO NOTHING"
            )
        from deadfall.db.skill_migration import migrate

        await migrate(db)
