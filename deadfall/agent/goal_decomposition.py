"""One initial decomposition using the task's normal provider and tool policy."""

import asyncio
import logging
from deadfall.agent.assembly import assemble_agent
from deadfall.agent.session import AgentSession
from deadfall.agent.run_context import scope
from deadfall.db.connection import pool
from deadfall.db.lifecycle import lock_task

log = logging.getLogger(__name__)
MANDATE = """
Extract only constraints explicitly stated by the operator; call set_constraints first when present.
Register explicitly named target scope with add_task_scope, preserving the full hostname and minimal scope.
Never broaden a URL's hostname into its parent domain or invent a target.
Then call set_goals with independent, verifiable final deliverables. Reconnaissance, attack steps and
verification processes are not separate final goals. Do not invent goals. These three steps may be skipped
only when their corresponding information is absent from the operator's task.
"""


async def initialize(task_id, planner_bundle, model_pool, *, data_dir="", skill_dir="", proxy_addr=""):
    task = await pool().fetchrow("SELECT * FROM tasks WHERE id=$1", task_id)
    if task["goals_initialized"]:
        return
    eid = task["exploration_id"]
    originals = await pool().fetch(
        "SELECT id,payload,updated_at FROM exploration_nodes WHERE exploration_id=$1 AND kind='goal' ORDER BY id", eid)
    # Human-authored independent goals take precedence over initial automatic decomposition.
    if await pool().fetchval("SELECT 1 FROM exploration_nodes WHERE exploration_id=$1 AND kind='goal' AND origin='human' LIMIT 1", eid):
        await pool().execute("UPDATE tasks SET goals_initialized=true WHERE id=$1", task_id)
        return
    bundle, success = None, False
    try:
        bundle = await assemble_agent(task_id=task_id, exploration_id=eid, agent_key="goals", pool=model_pool,
                                      data_dir=data_dir, skill_dir=skill_dir, proxy_addr=proxy_addr)
        registry = bundle.registry.copy()
        registry._tools = {k: v for k, v in registry._tools.items() if k in ("set_constraints", "add_task_scope", "set_goals")}
        with scope(task_id=task_id, exploration_id=eid, agent_key="goals", intent_id=None,
                   session_id=f"exp{eid}-goals", lease_token=""):
            from deadfall.llmpool.cache import join_system_prompt

            base_prompt = await bundle.prompt_for_run()
            session = AgentSession(pool=model_pool, registry=registry,
                                   system_prompt=join_system_prompt(MANDATE.strip(), base_prompt, use_boundary=True),
                                   preferred_profile=bundle.preferred_profile or planner_bundle.preferred_profile, max_turns=8,
                                   run_timeout_seconds=120,
                                   deadline_unix=task["deadline_at"].timestamp() if task["deadline_at"] else 0,
                                   hooks=bundle.hooks, permission_ctx=bundle.permission_ctx)
            await session.run(f"Task goal:\n{task['goal']}\n\nTask description:\n{task['description']}")
            success = session.stop_reason in ("completed", "max_turns")
    except asyncio.CancelledError:
        raise
    except Exception:
        log.warning("task %s goal decomposition retained its original goal", task_id, exc_info=True)
    finally:
        if bundle:
            await bundle.catalog.disconnect_mcp()
    async with pool().acquire() as conn, conn.transaction():
        latest = await lock_task(conn, task_id)
        if latest["goals_initialized"]:
            return
        new_ids = await conn.fetch(
            "SELECT id FROM exploration_nodes WHERE exploration_id=$1 AND kind='goal' AND origin='goals' AND NOT id=ANY($2::bigint[])",
            eid, [r["id"] for r in originals])
        if success and new_ids:
            for old in originals:
                await conn.execute(
                    "DELETE FROM exploration_nodes WHERE id=$1 AND updated_at=$2 AND state='open' AND origin='user'",
                    old["id"], old["updated_at"])
        else:
            await conn.execute("DELETE FROM exploration_nodes WHERE id=ANY($1::bigint[])", [r["id"] for r in new_ids])
        await conn.execute("UPDATE tasks SET goals_initialized=true WHERE id=$1", task_id)
