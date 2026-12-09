from __future__ import annotations

import logging
from datetime import datetime, timezone
from typing import Any

try:
    from deadfall.db.connection import pool
except ImportError:  # pragma: no cover - allows pure markdown rendering tests without asyncpg
    pool = None  # type: ignore[assignment]

from deadfall.report.findings import poe_label

log = logging.getLogger("deadfall.report")

_DISMISSED_STATUSES = ("false_positive", "duplicate", "ignored")
_SEVERITY_ORDER_SQL = (
    "CASE lower(COALESCE(severity,'')) "
    "WHEN 'critical' THEN 1 WHEN 'high' THEN 2 WHEN 'medium' THEN 3 "
    "WHEN 'low' THEN 4 WHEN 'info' THEN 5 ELSE 99 END"
)


async def generate_task_report(task_id: int, *, include_dismissed: bool = False) -> dict[str, Any]:
    if pool is None:
        from deadfall.db.connection import pool as _db_pool

        p = _db_pool()
    else:
        p = pool()

    task = await p.fetchrow("SELECT * FROM tasks WHERE id = $1", task_id)
    if not task:
        raise ValueError(f"task {task_id} not found")

    if include_dismissed:
        findings = await p.fetch(
            f"SELECT * FROM findings WHERE task_id = $1 ORDER BY {_SEVERITY_ORDER_SQL} ASC, id DESC",
            task_id,
        )
    else:
        findings = await p.fetch(
            "SELECT * FROM findings WHERE task_id = $1 "
            "AND COALESCE(status, 'pending') NOT IN ('false_positive', 'duplicate', 'ignored') "
            f"ORDER BY {_SEVERITY_ORDER_SQL} ASC, id DESC",
            task_id,
        )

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
        "include_dismissed": include_dismissed,
        "assets": [dict(a) for a in assets],
        "asset_counts": {kind: sum(a["type"] == kind for a in assets) for kind in sorted({a["type"] for a in assets})},
        "nodes": [dict(n) for n in nodes],
        "coverage": await load(task_id) if task["coverage_enabled"] else None,
    }


def _fallback_coverage_markdown(ledger: dict[str, Any]) -> str:
    import html

    def safe(value: Any) -> str:
        return (
            html.escape(str(value))
            .replace("\\", "\\\\")
            .replace("|", "\\|")
            .replace("`", "\\`")
            .replace("*", "\\*")
            .replace("_", "\\_")
        )

    completeness = ledger.get("completeness") or {}
    entries = ledger.get("entries") or []
    gaps = ledger.get("gaps") or []
    lines = [
        "## Coverage gaps",
        str(completeness.get("caveat") or ""),
        f"Recorded risk entries: {len(entries)}. Open gaps: {len(gaps)}.",
    ]
    lines += [
        f"- {safe(g.get('kind', ''))}: {safe(g.get('surface', ''))} {safe(g.get('risk_area', ''))}"
        for g in gaps[:200]
    ]
    if len(gaps) > 200:
        lines.append(f"- and {len(gaps) - 200} more (see the coverage API)")
    return "\n\n".join(lines[:3]) + "\n\n" + "\n".join(lines[3:])


def render_task_report_markdown(report: dict[str, Any]) -> str:
    """Render a task report dictionary from generate_task_report into Markdown."""
    task = report.get("task") or {}
    findings = report.get("findings") or []
    asset_counts = report.get("asset_counts") or {}
    title = task.get("description") or task.get("name") or "Security report"
    parts = [
        f"# {title}",
        f"Generated: {datetime.now(timezone.utc).isoformat()}",
        f"Findings: {report.get('finding_count', len(findings))}",
        "## Goal\n\n" + (task.get("goal") or "No goal specified"),
        "## Assets\n\n"
        + ("\n".join(f"- {kind}: {count}" for kind, count in asset_counts.items()) or "No assets recorded"),
    ]
    if not findings:
        parts.append("No findings recorded.")
    for finding in findings:
        name = finding.get("name") or finding.get("vulnclass") or f"Finding #{finding.get('id', '')}"
        sev = finding.get("severity") or "unknown"
        status = finding.get("status") or "pending"
        report_state = finding.get("report_state") or "none"
        ver_status = finding.get("verification_status") or "unverified"
        ver_note = str(finding.get("verification_note") or "").strip()
        ver_line = f"- Verification: {ver_status}" + (f" — {ver_note}" if ver_note else "")
        parts.append(
            "\n".join(
                [
                    f"## {name} ({sev})",
                    "",
                    f"- Severity: {sev}",
                    f"- Status: {status}",
                    f"- Report state: {report_state}",
                    ver_line,
                    f"- Proof strength: {poe_label(finding.get('poe_level', 0))}",
                ]
            )
        )
        for key, heading in (
            ("summary", "Summary"),
            ("evidence", "Evidence"),
            ("counterevidence", "Counterevidence"),
            ("confidence_rationale", "Confidence rationale"),
            ("report", "Report"),
        ):
            if finding.get(key):
                parts.append(f"### {heading}\n\n{finding[key]}")
    if report.get("coverage") is not None:
        try:
            from deadfall.db.coverage_ledger import markdown as coverage_markdown

            parts.append(coverage_markdown(report["coverage"]))
        except ImportError:
            parts.append(_fallback_coverage_markdown(report["coverage"]))
    return "\n\n".join(parts)
