from __future__ import annotations

import logging
from typing import Any

from deadfall.db.connection import pool

log = logging.getLogger("deadfall.report")


async def generate_task_report(task_id: int) -> dict[str, Any]:
    p = pool()

    task = await p.fetchrow("SELECT * FROM tasks WHERE id = $1", task_id)
    if not task:
        raise ValueError(f"task {task_id} not found")

    findings = await p.fetch("SELECT * FROM findings WHERE task_id = $1 ORDER BY created_at", task_id)

    exploration = await p.fetchrow("SELECT * FROM explorations WHERE id = $1", task["exploration_id"])

    nodes = await p.fetch(
        "SELECT * FROM exploration_nodes WHERE exploration_id = $1 ORDER BY id",
        task["exploration_id"],
    )

    assets = await p.fetch(
        "SELECT a.* FROM assets a JOIN task_asset_links l ON l.asset_id = a.id WHERE l.task_id = $1",
        task_id,
    )

    severity_counts: dict[str, int] = {}
    for f in findings:
        sev = f["severity"] or "unknown"
        severity_counts[sev] = severity_counts.get(sev, 0) + 1
    from deadfall.db.coverage_ledger import load

    return {
        "task": dict(task),
        "exploration": dict(exploration) if exploration else None,
        "findings": [dict(f) for f in findings],
        "finding_count": len(findings),
        "severity_counts": severity_counts,
        "assets": [dict(a) for a in assets],
        "nodes": [dict(n) for n in nodes],
        "coverage": await load(task_id) if task["coverage_enabled"] else None,
    }
