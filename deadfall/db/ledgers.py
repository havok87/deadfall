"""Hypothesis and capability ledgers for chained exploitation (PARITY-004)."""

from __future__ import annotations

import json
from typing import Any

from deadfall.db.connection import pool
from deadfall.db.records import decoded

HYPOTHESIS_STATUSES = ("open", "testing", "confirmed", "refuted", "superseded")
CAPABILITY_KINDS = ("credential", "session", "access", "code_exec", "file_read", "ssrf", "info_leak", "other")


async def record_hypothesis(
    task_id: int,
    exploration_id: int,
    *,
    title: str,
    statement: str = "",
    vulnclass: str = "",
    target: str = "",
    status: str = "open",
    evidence_refs: list[Any] | None = None,
    capability_ids: list[int] | None = None,
    priority: int = 5,
    intent_id: int | None = None,
    origin: str = "worker",
    hypothesis_id: int | None = None,
    connection=None,
) -> dict[str, Any]:
    title = str(title or "").strip()
    if not title and hypothesis_id is None:
        raise ValueError("hypothesis title is required")
    status = str(status or "open").strip().lower()
    if status not in HYPOTHESIS_STATUSES:
        raise ValueError(f"invalid hypothesis status {status!r}; use {', '.join(HYPOTHESIS_STATUSES)}")
    db = connection or pool()
    ev_json = json.dumps(list(evidence_refs or []), default=str)
    cap_json = json.dumps([int(c) for c in (capability_ids or []) if str(c).isdigit()])
    if hypothesis_id:
        row = await db.fetchrow(
            """UPDATE task_hypotheses
               SET title=CASE WHEN $2<>'' THEN $2 ELSE title END,
                   statement=CASE WHEN $3<>'' THEN $3 ELSE statement END,
                   vulnclass=CASE WHEN $4<>'' THEN $4 ELSE vulnclass END,
                   target=CASE WHEN $5<>'' THEN $5 ELSE target END,
                   status=$6,
                   evidence_refs=CASE WHEN $7::jsonb<>'[]'::jsonb THEN $7::jsonb ELSE evidence_refs END,
                   capability_ids=CASE WHEN $8::jsonb<>'[]'::jsonb THEN $8::jsonb ELSE capability_ids END,
                   priority=$9,
                   updated_at=now()
               WHERE id=$1 AND task_id=$10 RETURNING *""",
            int(hypothesis_id),
            title,
            str(statement or "").strip(),
            str(vulnclass or "").strip(),
            str(target or "").strip(),
            status,
            ev_json,
            cap_json,
            int(priority or 5),
            int(task_id),
        )
        if row is None:
            raise ValueError(f"hypothesis #{hypothesis_id} not found for task #{task_id}")
        return decoded(row)
    row = await db.fetchrow(
        """INSERT INTO task_hypotheses
           (task_id,exploration_id,intent_id,title,statement,vulnclass,target,status,evidence_refs,capability_ids,priority,origin)
           VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9::jsonb,$10::jsonb,$11,$12) RETURNING *""",
        int(task_id),
        int(exploration_id),
        int(intent_id) if intent_id else None,
        title,
        str(statement or "").strip(),
        str(vulnclass or "").strip(),
        str(target or "").strip(),
        status,
        ev_json,
        cap_json,
        int(priority or 5),
        str(origin or "worker"),
    )
    return decoded(row)


async def list_hypotheses(task_id: int, *, status: str | None = None, limit: int = 50) -> list[dict[str, Any]]:
    limit = max(1, min(int(limit or 50), 200))
    if status:
        status = str(status).strip().lower()
        if status not in HYPOTHESIS_STATUSES:
            raise ValueError(f"invalid hypothesis status {status!r}")
        rows = await pool().fetch(
            "SELECT * FROM task_hypotheses WHERE task_id=$1 AND status=$2 ORDER BY priority DESC, id DESC LIMIT $3",
            int(task_id),
            status,
            limit,
        )
    else:
        rows = await pool().fetch(
            "SELECT * FROM task_hypotheses WHERE task_id=$1 ORDER BY priority DESC, id DESC LIMIT $2",
            int(task_id),
            limit,
        )
    return [decoded(r) for r in rows]


async def record_capability(
    task_id: int,
    exploration_id: int,
    *,
    name: str,
    kind: str = "access",
    scope: str = "",
    detail: str = "",
    evidence_refs: list[Any] | None = None,
    active: bool = True,
    intent_id: int | None = None,
    origin: str = "worker",
    capability_id: int | None = None,
    connection=None,
) -> dict[str, Any]:
    name = str(name or "").strip()
    if not name and capability_id is None:
        raise ValueError("capability name is required")
    kind = str(kind or "access").strip().lower()
    if kind not in CAPABILITY_KINDS:
        raise ValueError(f"invalid capability kind {kind!r}; use {', '.join(CAPABILITY_KINDS)}")
    db = connection or pool()
    ev_json = json.dumps(list(evidence_refs or []), default=str)
    if capability_id:
        row = await db.fetchrow(
            """UPDATE task_capabilities
               SET name=CASE WHEN $2<>'' THEN $2 ELSE name END,
                   kind=$3,
                   scope=CASE WHEN $4<>'' THEN $4 ELSE scope END,
                   detail=CASE WHEN $5<>'' THEN $5 ELSE detail END,
                   evidence_refs=CASE WHEN $6::jsonb<>'[]'::jsonb THEN $6::jsonb ELSE evidence_refs END,
                   active=$7,
                   updated_at=now()
               WHERE id=$1 AND task_id=$8 RETURNING *""",
            int(capability_id),
            name,
            kind,
            str(scope or "").strip(),
            str(detail or "").strip(),
            ev_json,
            bool(active),
            int(task_id),
        )
        if row is None:
            raise ValueError(f"capability #{capability_id} not found for task #{task_id}")
        return decoded(row)
    row = await db.fetchrow(
        """INSERT INTO task_capabilities
           (task_id,exploration_id,intent_id,name,kind,scope,detail,evidence_refs,active,origin)
           VALUES($1,$2,$3,$4,$5,$6,$7,$8::jsonb,$9,$10) RETURNING *""",
        int(task_id),
        int(exploration_id),
        int(intent_id) if intent_id else None,
        name,
        kind,
        str(scope or "").strip(),
        str(detail or "").strip(),
        ev_json,
        bool(active),
        str(origin or "worker"),
    )
    return decoded(row)


async def list_capabilities(task_id: int, *, active_only: bool = True, limit: int = 50) -> list[dict[str, Any]]:
    limit = max(1, min(int(limit or 50), 200))
    if active_only:
        rows = await pool().fetch(
            "SELECT * FROM task_capabilities WHERE task_id=$1 AND active ORDER BY id DESC LIMIT $2",
            int(task_id),
            limit,
        )
    else:
        rows = await pool().fetch(
            "SELECT * FROM task_capabilities WHERE task_id=$1 ORDER BY id DESC LIMIT $2",
            int(task_id),
            limit,
        )
    return [decoded(r) for r in rows]


async def ledger_prompt_block(task_id: int, *, max_items: int = 12) -> str:
    """Render concise active capabilities & open hypotheses for planner/worker context."""
    try:
        hyps = await list_hypotheses(task_id, limit=max_items)
        caps = await list_capabilities(task_id, active_only=True, limit=max_items)
    except Exception:
        return ""
    lines: list[str] = []
    if caps:
        lines.append("### Active Capabilities")
        for c in caps[:max_items]:
            scope = f" ({c['scope']})" if c.get("scope") else ""
            detail = f" — {c['detail'][:160]}" if c.get("detail") else ""
            lines.append(f"- [cap#{c['id']} {c['kind']}] {c['name']}{scope}{detail}")
    active_hyps = [h for h in hyps if h.get("status") in ("open", "testing", "confirmed")]
    if active_hyps:
        lines.append("### Hypotheses")
        for h in active_hyps[:max_items]:
            target = f" on {h['target']}" if h.get("target") else ""
            lines.append(f"- [hyp#{h['id']} {h['status']}] {h['title']}{target}")
    return "\n".join(lines)
