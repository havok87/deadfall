"""Notification event helpers for non-finding sources such as exploration broadcasts."""

from __future__ import annotations

import json
import logging
from typing import Any

from deadfall.notify.render import one_line

log = logging.getLogger("deadfall.notify.events")

BROADCAST_NODE_KINDS: tuple[str, ...] = ("goal", "intent", "fact", "hint", "digest")

_SUMMARY_FIELDS: dict[str, tuple[str, ...]] = {
    "goal": ("text", "summary"),
    "intent": ("summary", "description", "text"),
    "fact": ("summary", "detail", "description", "text"),
    "hint": ("text", "summary"),
    "digest": ("body", "summary", "text"),
}


def extract_broadcast_summary(node_kind: str, payload: Any) -> str:
    """Extract the human-readable broadcast message from an exploration node payload."""
    obj = payload
    if isinstance(obj, str):
        stripped = obj.strip()
        if not stripped:
            return ""
        try:
            obj = json.loads(stripped)
        except ValueError:
            return stripped
    if isinstance(obj, dict):
        for field in _SUMMARY_FIELDS.get(node_kind, ()):
            val = obj.get(field)
            if isinstance(val, str) and val.strip():
                return val.strip()
        for field in ("summary", "text", "description", "body", "detail", "name"):
            val = obj.get(field)
            if isinstance(val, str) and val.strip():
                return val.strip()
        return json.dumps(obj, ensure_ascii=False, default=str)
    return str(obj or "").strip()


def _safe_json_dumps(snapshot: dict[str, Any]) -> str:
    return json.dumps(snapshot, default=str).replace("\\u0000", "")


async def emit_exploration_broadcast(
    conn,
    *,
    exploration_id: int,
    node_id: int,
    node_kind: str,
    state: str = "",
    payload: Any = None,
    origin: str = "",
    task_id: int | None = None,
    task_name: str = "",
    asset_ids: list[int] | None = None,
) -> bool:
    """Queue an exploration_broadcast notification event in the active DB transaction.

    Skips ``finding`` nodes (already covered by ``finding_created``) and the
    synthetic ``fact``/``origin`` task-root node.
    """
    if node_kind not in BROADCAST_NODE_KINDS:
        return False
    if node_kind == "fact" and state == "origin":
        return False

    resolved_task_id = task_id
    resolved_task_name = task_name
    if resolved_task_id is None or not resolved_task_name:
        task_row = await conn.fetchrow(
            "SELECT id, name FROM tasks WHERE exploration_id=$1 ORDER BY id LIMIT 1",
            exploration_id,
        )
        if task_row:
            if resolved_task_id is None:
                resolved_task_id = int(task_row["id"])
            if not resolved_task_name:
                resolved_task_name = str(task_row["name"] or "")

    summary = extract_broadcast_summary(node_kind, payload)
    title = one_line(summary, 120) or f"Exploration {node_kind}"
    normalized_assets = [int(a) for a in (asset_ids or []) if str(a).isdigit()]
    snapshot: dict[str, Any] = {
        "event": "exploration_broadcast",
        "node_id": int(node_id),
        "exploration_id": int(exploration_id),
        "node_kind": node_kind,
        "state": state or "",
        "origin": origin or "",
        "task_id": resolved_task_id,
        "task_name": resolved_task_name,
        "name": title,
        "summary": summary,
        "asset_ids": normalized_assets,
    }
    await conn.execute(
        "INSERT INTO notification_events(kind,finding_id,snapshot) VALUES('exploration_broadcast',0,$1::jsonb)",
        _safe_json_dumps(snapshot),
    )
    return True
