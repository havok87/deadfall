"""Persisted, bounded approval evidence and exact call completion."""

from __future__ import annotations

import hashlib
from datetime import datetime, timezone

from deadfall.agent.run_context import current
from deadfall.db.connection import pool
from deadfall.db.sanitize import json_text, text


def digest(value):
    return hashlib.sha256(json_text(value).encode()).hexdigest()


async def capture(decision, tool_input):
    ctx = current.get()
    result = {
        "run_id": (ctx.run_id or ctx.session_id) if ctx else "",
        "tool_use_id": ctx.tool_use_id if ctx else "",
        "correlation": "exact" if ctx and (ctx.run_id or ctx.session_id) and ctx.tool_use_id else "unavailable",
        "input_digest": digest(tool_input),
        "user_message": "",
        "context": [],
        "captured_at": datetime.now(timezone.utc).isoformat(),
        "initial_action": decision.action,
        "initial_reason": decision.message,
        "rule_name": decision.rule_name,
        "effective_action": decision.action,
        "execution_status": "not_started"
        if decision.action == "ask"
        else "not_executed"
        if decision.action == "deny"
        else "awaiting_result"
        if ctx and (ctx.run_id or ctx.session_id) and ctx.tool_use_id
        else "unknown",
        **decision.audit,
    }
    if result.get("model_input"):
        result["model_input_digest"] = digest(result["model_input"])
        background = result["model_input"].get("background") or {}
        result["user_message"] = background.get("text", "")
        result["user_truncated"] = bool(background.get("truncated"))
    if ctx:
        result.update(
            exploration_id=ctx.exploration_id, node_id=ctx.intent_id, main_seg=ctx.main_seg, agent_key=ctx.agent_key
        )
        if ctx.conversation_id:
            rows = await pool().fetch(
                "SELECT * FROM conversation_activities WHERE conversation_id=$1 ORDER BY id DESC LIMIT 13",
                ctx.conversation_id,
            )
        elif ctx.exploration_id:
            rows = await pool().fetch(
                """SELECT * FROM activity WHERE exploration_id=$1 AND worker=$2
                AND node_id IS NOT DISTINCT FROM $3 AND main_seg IS NOT DISTINCT FROM $4
                ORDER BY id DESC LIMIT 13""",
                ctx.exploration_id,
                ctx.agent_key,
                ctx.intent_id,
                ctx.main_seg,
            )
        else:
            rows = []
        result["context_truncated"] = len(rows) > 12
        result["activity_anchor"] = max((r["id"] for r in rows), default=0)
        for r in reversed(rows[:12]):
            value = text(r["detail"] or r["summary"] or "")
            result["context"].append(
                {
                    "kind": r["kind"],
                    "tool": r["tool"],
                    "tool_use_id": r["tool_use_id"],
                    "text": value[:2000],
                    "truncated": len(value) > 2000,
                    "is_error": r["is_error"],
                }
            )
    return result


async def resolve(ident, status, action, reason, actor, *, approver="", address=""):
    if actor not in ("human", "rule", "model", "system"):
        raise ValueError("invalid deciding actor")
    patch = dict(
        effective_action=action,
        decision_reason=reason,
        execution_status="awaiting_result" if action == "allow" else "not_executed",
    )
    if approver:
        patch["approver"] = approver
    if address:
        patch["approver_addr"] = address
    async with pool().acquire() as conn, conn.transaction():
        previous = await conn.fetchrow("SELECT * FROM intercept_pending WHERE id=$1", ident)
        if previous and previous["decision_source"] == "target":
            from deadfall.intercept.targets import lock_scope, pin_approval
            ref = (("task_id", int(previous["task_id"])) if previous["task_id"]
                   else ("conversation_id", previous["conversation_id"]))
            await lock_scope(conn, ref)
            previous = await conn.fetchrow("SELECT * FROM intercept_pending WHERE id=$1 FOR UPDATE", ident)
            if previous["status"] != "pending":
                return None
            if status == "allowed" and action == "allow" and actor == "human":
                patch["targets"] = await pin_approval(conn, previous, approver or actor)
            elif action == "allow":
                # Automatic timeout/fallback cannot approve addresses.
                action, status = "deny", "timeout"
                patch.update(effective_action="deny", execution_status="not_executed")
        return await conn.fetchrow(
        """UPDATE intercept_pending SET status=$2,decided_at=now(),decided_by=$5,
        reason=CASE WHEN $6='' THEN reason ELSE $6 END,
        audit=CASE WHEN audit IS NULL THEN NULL ELSE audit || $3::jsonb ||
          CASE WHEN $4='allow' AND audit->>'correlation' IS DISTINCT FROM 'exact'
          THEN '{"execution_status":"unknown"}'::jsonb ELSE '{}'::jsonb END END
        WHERE id=$1 AND status='pending' RETURNING *""",
        ident,
        status,
        json_text(patch),
        action,
        actor,
        text(reason),
        )


async def complete(ident, run_id, call_id, output, is_error):
    output = text(output)
    patch = dict(
        execution_status="failed" if is_error else "succeeded",
        output=output[:16000],
        output_truncated=len(output) > 16000,
        execution_ended_at=datetime.now(timezone.utc).isoformat(),
    )
    return await pool().execute(
        """UPDATE intercept_pending SET audit=audit || $4::jsonb WHERE id=$1
        AND audit->>'run_id'=$2 AND audit->>'tool_use_id'=$3
        AND audit->>'effective_action'='allow' AND audit->>'execution_status'='awaiting_result'""",
        ident,
        run_id,
        call_id,
        json_text(patch),
    )
