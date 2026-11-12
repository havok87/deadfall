from __future__ import annotations

from deadfall.db.connection import pool


async def group_by_vulnclass(task_id: int) -> list[dict]:
    rows = await pool().fetch(
        "SELECT vulnclass, count(*) AS count FROM findings WHERE task_id = $1 GROUP BY vulnclass ORDER BY count DESC",
        task_id,
    )
    return [dict(r) for r in rows]


async def group_by_severity(task_id: int) -> list[dict]:
    rows = await pool().fetch(
        "SELECT severity, count(*) AS count FROM findings WHERE task_id = $1 GROUP BY severity ORDER BY count DESC",
        task_id,
    )
    return [dict(r) for r in rows]


async def finding_tree(task_id: int) -> dict:
    rows = await pool().fetch(
        "SELECT id, name AS title, severity, vulnclass, status FROM findings "
        "WHERE task_id = $1 ORDER BY severity, vulnclass, id",
        task_id,
    )
    tree: dict = {}
    for r in rows:
        sev = r["severity"] or "unknown"
        vc = r["vulnclass"] or "uncategorized"
        tree.setdefault(sev, {}).setdefault(vc, []).append(dict(r))
    return tree


async def finding_stats(task_id: int) -> dict:
    sev_rows = await pool().fetch(
        "SELECT severity, count(*) AS cnt FROM findings WHERE task_id = $1 GROUP BY severity",
        task_id,
    )
    status_rows = await pool().fetch(
        "SELECT status, count(*) AS cnt FROM findings WHERE task_id = $1 GROUP BY status",
        task_id,
    )
    by_severity = {r["severity"]: r["cnt"] for r in sev_rows}
    by_status = {r["status"]: r["cnt"] for r in status_rows}
    return {
        "total": sum(by_severity.values()),
        "by_severity": by_severity,
        "by_status": by_status,
    }
