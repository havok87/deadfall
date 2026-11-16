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

    findings = await p.fetch(
        "SELECT * FROM findings WHERE task_id=$1 ORDER BY CASE severity WHEN 'critical' THEN 4 WHEN 'high' THEN 3 "
        "WHEN 'medium' THEN 2 WHEN 'low' THEN 1 ELSE 0 END DESC,created_at DESC,id DESC", task_id)

    exploration = await p.fetchrow("SELECT * FROM explorations WHERE id = $1", task["exploration_id"])

    nodes = await p.fetch(
        "SELECT * FROM exploration_nodes WHERE exploration_id = $1 ORDER BY id",
        task["exploration_id"],
    )

    assets = await p.fetch(
        "SELECT DISTINCT a.* FROM assets a WHERE EXISTS(SELECT 1 FROM task_asset_links l WHERE l.asset_id=a.id AND l.task_id=$1) "
        "OR EXISTS(SELECT 1 FROM exploration_anchors ea JOIN exploration_nodes n ON n.id=ea.node_id "
        "JOIN tasks t ON t.exploration_id=n.exploration_id WHERE t.id=$1 AND ea.asset_id=a.id) ORDER BY a.id",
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
        "asset_counts": {kind: sum(a["type"] == kind for a in assets) for kind in sorted({a["type"] for a in assets})},
        "nodes": [dict(n) for n in nodes],
        "coverage": await load(task_id) if task["coverage_enabled"] else None,
    }
