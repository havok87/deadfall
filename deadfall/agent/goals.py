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
