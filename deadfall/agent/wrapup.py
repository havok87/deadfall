from __future__ import annotations

import json

from deadfall.agent.goals import evaluate_goals
from deadfall.agent.session import AgentSession
from deadfall.agent.taskclock import TaskClock
from deadfall.db.connection import pool as db_pool


async def run_wrapup(
    session: AgentSession,
    clock: TaskClock,
    exploration_id: int,
) -> str:
    db = db_pool()

    goal_statuses = await evaluate_goals(exploration_id)
    goals_summary = "\n".join(f"- {'[MET]' if g.met else '[OPEN]'} {g.text}" for g in goal_statuses)

    finding_count = await db.fetchval(
        "SELECT count(*) FROM exploration_nodes WHERE exploration_id = $1 AND kind = 'finding'",
        exploration_id,
    )
    fact_count = await db.fetchval(
        "SELECT count(*) FROM exploration_nodes WHERE exploration_id = $1 AND kind = 'fact'",
        exploration_id,
    )

    prompt = (
        f"{clock.wrapup_message()}\n\n"
        f"Goals:\n{goals_summary}\n\n"
        f"Stats: {finding_count} findings, {fact_count} facts recorded."
    )
    task = await db.fetchrow("SELECT id,coverage_enabled FROM tasks WHERE exploration_id=$1 ORDER BY id LIMIT 1", exploration_id)
    if task and task["coverage_enabled"]:
        from deadfall.db.coverage_ledger import load, planner_view
        from deadfall.agent.untrusted import Envelope

        env = Envelope()
        prompt += env.intro() + env.wrap("coverage_ledger", planner_view(await load(task["id"]), wrapup=True))

    clock._wrapup_started = True
    original_max = session.max_turns
    session.max_turns = clock.wrapup_max_turns

    try:
        summary = await session.run(prompt)
    finally:
        session.max_turns = original_max

    payload = {"text": summary}
    digest_id = await db.fetchval(
        "INSERT INTO exploration_nodes "
        "(exploration_id, kind, state, payload, created_at, updated_at) "
        "VALUES ($1, 'digest', 'active', $2::jsonb, now(), now()) RETURNING id",
        exploration_id,
        json.dumps(payload),
    )
    if digest_id is not None:
        from deadfall.notify.events import emit_exploration_broadcast

        await emit_exploration_broadcast(
            db,
            exploration_id=exploration_id,
            node_id=digest_id,
            node_kind="digest",
            state="active",
            payload=payload,
            origin="wrapup",
            task_id=task["id"] if task else None,
        )

    return summary
