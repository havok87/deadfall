from __future__ import annotations

from deadfall.db.connection import pool


async def build_digest(exploration_id: int) -> str:
    p = pool()

    goal_rows = await p.fetch(
        "SELECT state, count(*)::int AS n FROM exploration_nodes"
        " WHERE exploration_id = $1 AND kind = 'goal' GROUP BY state",
        exploration_id,
    )
    goal_total = sum(r["n"] for r in goal_rows)
    goal_status = ", ".join(f"{r['state']}={r['n']}" for r in goal_rows)

    intent_rows = await p.fetch(
        "SELECT state, count(*)::int AS n FROM exploration_nodes"
        " WHERE exploration_id = $1 AND kind = 'intent' GROUP BY state",
        exploration_id,
    )
    intent_total = sum(r["n"] for r in intent_rows)
    intent_status = ", ".join(f"{r['state']}={r['n']}" for r in intent_rows)

    fact_count = await p.fetchval(
        "SELECT count(*)::int FROM exploration_nodes WHERE exploration_id = $1 AND kind = 'fact'",
        exploration_id,
    )

    finding_rows = await p.fetch(
        "SELECT payload->>'severity' AS sev, count(*)::int AS n"
        " FROM exploration_nodes"
        " WHERE exploration_id = $1 AND kind = 'finding' GROUP BY sev",
        exploration_id,
    )
    finding_total = sum(r["n"] for r in finding_rows)
    finding_by_sev = ", ".join(f"{r['sev'] or 'unknown'}={r['n']}" for r in finding_rows)

    asset_rows = await p.fetch(
        "SELECT type, count(*)::int AS n FROM assets"
        " WHERE id = ANY("
        "   SELECT (payload->>'asset_id')::bigint FROM exploration_nodes"
        "   WHERE exploration_id = $1 AND payload ? 'asset_id'"
        " ) GROUP BY type",
        exploration_id,
    )
    asset_total = sum(r["n"] for r in asset_rows)
    asset_by_type = ", ".join(f"{r['type']}={r['n']}" for r in asset_rows)

    activity_rows = await p.fetch(
        "SELECT kind AS activity_type, summary"
        " FROM activity WHERE exploration_id = $1"
        " ORDER BY created_at DESC LIMIT 5",
        exploration_id,
    )

    lines = [
        f"# Exploration {exploration_id} Digest",
        "",
        f"**Goals:** {goal_total} ({goal_status})" if goal_total else "**Goals:** 0",
        f"**Intents:** {intent_total} ({intent_status})" if intent_total else "**Intents:** 0",
        f"**Facts:** {fact_count}",
        f"**Findings:** {finding_total} ({finding_by_sev})" if finding_total else "**Findings:** 0",
        f"**Assets:** {asset_total} ({asset_by_type})" if asset_total else "**Assets:** 0",
        "",
        "## Recent Activity",
    ]
    if activity_rows:
        for r in activity_rows:
            lines.append(f"- **{r['activity_type']}**: {r['summary'] or '(no summary)'}")
    else:
        lines.append("- (none)")

    return "\n".join(lines)
