from __future__ import annotations

from dataclasses import dataclass

from deadfall.db.connection import pool as db_pool
from deadfall.agent.graph_nodes import text as node_text


@dataclass
class GoalStatus:
    goal_id: int
    text: str
    met: bool
    evidence: str = ""


async def evaluate_goals(exploration_id: int) -> list[GoalStatus]:
    db = db_pool()
    rows = await db.fetch(
        "SELECT id, payload, state FROM exploration_nodes WHERE exploration_id = $1 AND kind = 'goal'",
        exploration_id,
    )

    results: list[GoalStatus] = []
    for row in rows:
        met = row["state"] == "met"
        evidence = ""

        if not met:
            edge = await db.fetchrow(
                "SELECT e.dst_id FROM exploration_edges e "
                "JOIN exploration_nodes n ON n.id = e.src_id "
                "WHERE n.exploration_id = $1 AND e.dst_id = $2 AND e.rel = 'proves' "
                "AND n.kind = 'finding' AND n.state = 'confirmed'",
                exploration_id,
                row["id"],
            )
            if edge:
                met = True
                evidence = "linked finding confirms goal"

        results.append(
            GoalStatus(
                goal_id=row["id"],
                text=node_text(dict(row)),
                met=met,
                evidence=evidence,
            )
        )

    return results


async def advance_round(exploration_id: int) -> int:
    row = await db_pool().fetchrow(
        "UPDATE explorations SET round_no = round_no + 1, updated_at = now() WHERE id = $1 RETURNING round_no",
        exploration_id,
    )
    return row["round_no"]


async def check_all_goals_met(exploration_id: int) -> bool:
    statuses = await evaluate_goals(exploration_id)
    if not statuses:
        return False
    return all(s.met for s in statuses)


async def goal_progress_snapshot(exploration_id: int) -> dict:
    """Multi-signal progress snapshot combining goals, intents, findings, hypotheses, and capabilities."""
    db = db_pool()
    statuses = await evaluate_goals(exploration_id)
    open_intents = await db.fetchval(
        "SELECT count(*)::int FROM exploration_nodes WHERE exploration_id=$1 AND kind='intent' AND state IN ('open','running','paused')",
        exploration_id,
    ) or 0
    done_intents = await db.fetchval(
        "SELECT count(*)::int FROM exploration_nodes WHERE exploration_id=$1 AND kind='intent' AND state='done'",
        exploration_id,
    ) or 0
    findings = await db.fetchval(
        "SELECT count(*)::int FROM findings f JOIN tasks t ON t.id=f.task_id WHERE t.exploration_id=$1",
        exploration_id,
    ) or 0
    task_id = await db.fetchval("SELECT id FROM tasks WHERE exploration_id=$1 LIMIT 1", exploration_id)
    hypotheses = 0
    capabilities = 0
    if task_id:
        try:
            hypotheses = await db.fetchval("SELECT count(*)::int FROM task_hypotheses WHERE task_id=$1", task_id) or 0
            capabilities = await db.fetchval(
                "SELECT count(*)::int FROM task_capabilities WHERE task_id=$1 AND active=true", task_id
            ) or 0
        except Exception:
            pass
    return {
        "goals_total": len(statuses),
        "goals_met": sum(1 for s in statuses if s.met),
        "goals_open": sum(1 for s in statuses if not s.met),
        "intents_active": open_intents,
        "intents_done": done_intents,
        "findings": findings,
        "hypotheses": hypotheses,
        "capabilities": capabilities,
    }
