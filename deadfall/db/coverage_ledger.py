"""Risk-class coverage, separate from the existing asset coverage percentage."""

import unicodedata
from collections import Counter

from deadfall.db.connection import pool

OUTCOMES = ("reported", "no_issue_found", "ruled_out", "not_applicable", "needs_follow_up")
MAX_ROWS = 2000


def normalize(value):
    if not isinstance(value, str):
        raise ValueError("coverage fields must be strings")
    return " ".join(
        "".join(" " if unicodedata.category(c) == "Cc" or c in "\u2028\u2029" else c for c in value).split()
    )


def entry(data):
    result = {}
    for key, limit in (("surface", 200), ("risk_area", 64), ("evidence", 500), ("reason", 500)):
        value = normalize(data.get(key, ""))
        if key == "risk_area":
            value = value.lower()
        if len(value) > limit:
            raise ValueError(f"{key} too long (max {limit})")
        result[key] = value
    if not result["surface"] or not result["risk_area"]:
        raise ValueError("surface and risk_area are required")
    result["outcome"] = normalize(data.get("outcome", "")).lower()
    if result["outcome"] not in OUTCOMES:
        raise ValueError("outcome must be one of " + ", ".join(OUTCOMES))
    return result


def completeness(task):
    past_deadline = task.get("deadline_at") and task.get("completed_at") and task["completed_at"] >= task["deadline_at"]
    status = task.get("status")
    state = (
        "budget"
        if task.get("terminal_reason") == "budget" or task.get("end_reason") == "budget"
        else "timeout"
        if status == "timeout" or (status == "done" and past_deadline)
        else "aborted"
        if status in ("failed", "aborted", "stopped")
        else "paused"
        if task.get("paused") or status == "paused"
        else "complete"
        if status == "done"
        else "in_progress"
    )
    return {
        "complete": state == "complete",
        "state": state,
        "caveat": "Run ended normally. Classes listed as unexamined were not tested and are not clean."
        if state == "complete"
        else f"Incomplete scan ({state}): the absence of a finding does not mean the target is clean; unexamined classes and open gaps were not covered.",
    }


def build(entries, mandatory, state, findings=None):
    seen = {normalize(e["risk_area"]).lower() for e in entries}
    unexamined = sorted({normalize(c).lower() for c in mandatory if normalize(c)} - seen)
    gaps = [{"kind": "unrecorded_risk_class", "risk_area": c} for c in unexamined]
    for e in entries:
        kind = (
            "needs_follow_up"
            if e["outcome"] == "needs_follow_up"
            else "missing_evidence"
            if e["outcome"] == "no_issue_found" and not e["evidence"].strip()
            else "missing_reason"
            if e["outcome"] in ("ruled_out", "not_applicable") and not e["reason"].strip()
            else ""
        )
        if kind:
            gaps.append({"kind": kind, "surface": e["surface"], "risk_area": e["risk_area"]})
    return {
        "entries": entries,
        "gaps": gaps,
        "unexamined": unexamined,
        "findings_by_class": findings or {},
        "completeness": state,
    }


async def record(task_id, data, *, worker="", intent_id=None):
    value = entry(data)
    async with pool().acquire() as conn, conn.transaction():
        task = await conn.fetchrow("SELECT * FROM tasks WHERE id=$1 FOR UPDATE", task_id)
        if not task:
            raise ValueError("record_coverage requires a task context")
        if not task["coverage_enabled"]:
            raise ValueError("record_coverage is disabled: coverage is off for this task")
        if intent_id and not await conn.fetchval(
            "SELECT id FROM exploration_nodes WHERE id=$1 AND exploration_id=$2 AND kind='intent'",
            intent_id,
            task["exploration_id"],
        ):
            raise ValueError("intent must belong to this task")
        exists = await conn.fetchval(
            "SELECT 1 FROM coverage_ledger WHERE task_id=$1 AND surface=$2 AND risk_area=$3",
            task_id,
            value["surface"],
            value["risk_area"],
        )
        count = await conn.fetchval("SELECT count(*) FROM coverage_ledger WHERE task_id=$1", task_id)
        if not exists and count >= MAX_ROWS:
            raise ValueError(f"coverage ledger full (max {MAX_ROWS}); update an existing surface and risk_area")
        args = [
            task_id,
            *(value[k] for k in ("surface", "risk_area", "outcome", "evidence", "reason")),
            worker,
            intent_id,
        ]
        await conn.execute(
            "INSERT INTO coverage_ledger_history(task_id,surface,risk_area,outcome,evidence,reason,worker,intent_id) "
            "VALUES($1,$2,$3,$4,$5,$6,$7,$8)",
            *args,
        )
        row = await conn.fetchrow(
            "INSERT INTO coverage_ledger(task_id,surface,risk_area,outcome,evidence,reason,worker,intent_id) "
            "VALUES($1,$2,$3,$4,$5,$6,$7,$8) ON CONFLICT(task_id,surface,risk_area) DO UPDATE SET "
            "outcome=EXCLUDED.outcome,evidence=EXCLUDED.evidence,reason=EXCLUDED.reason,worker=EXCLUDED.worker,"
            "intent_id=EXCLUDED.intent_id,updated_at=now() RETURNING *",
            *args,
        )
    return {"recorded": True, "entry": dict(row), "gaps": build([value], [], {})["gaps"]}


async def load(task_id):
    db = pool()
    task = await db.fetchrow("SELECT * FROM tasks WHERE id=$1", task_id)
    if not task:
        raise ValueError("task not found")
    if not task["coverage_enabled"]:
        return build([], [], completeness(task))
    entries = [
        dict(r)
        for r in await db.fetch(
            "SELECT * FROM coverage_ledger WHERE task_id=$1 ORDER BY risk_area,surface",
            task_id,
        )
    ]
    classes = [
        r["risk_area"]
        for r in await db.fetch(
            "SELECT payload->>'vulnclass' AS risk_area FROM exploration_nodes "
            "WHERE exploration_id=$1 AND kind='goal' AND coalesce(payload->>'vulnclass','')<>''",
            task["exploration_id"],
        )
    ]
    findings = Counter()
    for row in await db.fetch(
        "SELECT vulnclass,count(*) AS n FROM findings WHERE task_id=$1 GROUP BY vulnclass", task_id
    ):
        key = normalize(row["vulnclass"] or "").lower()
        if key:
            findings[key] += row["n"]
    return build(entries, classes, completeness(task), dict(findings))


def planner_view(ledger, *, wrapup=False):
    limit = 25 if wrapup else 3
    return {
        "entry_count": len(ledger["entries"]),
        "outcomes": dict(Counter(e["outcome"] for e in ledger["entries"])),
        "gap_count": len(ledger["gaps"]),
        "gaps": ledger["gaps"][:limit],
        "additional_gaps": max(0, len(ledger["gaps"]) - limit),
        "unexamined": ledger["unexamined"],
        "completeness": ledger["completeness"],
    }


def markdown(ledger):
    def safe(value):
        # Agent-supplied ledger text stays literal, including pipes/backticks/HTML.
        import html

        return (
            html.escape(value)
            .replace("\\", "\\\\")
            .replace("|", "\\|")
            .replace("`", "\\`")
            .replace("*", "\\*")
            .replace("_", "\\_")
        )

    lines = [
        "## Coverage gaps",
        ledger["completeness"]["caveat"],
        f"Recorded risk entries: {len(ledger['entries'])}. Open gaps: {len(ledger['gaps'])}.",
    ]
    lines += [f"- {safe(g['kind'])}: {safe(g.get('surface', ''))} {safe(g['risk_area'])}" for g in ledger["gaps"][:200]]
    if len(ledger["gaps"]) > 200:
        lines.append(f"- and {len(ledger['gaps']) - 200} more (see the coverage API)")
    return "\n\n".join(lines[:3]) + "\n\n" + "\n".join(lines[3:])
