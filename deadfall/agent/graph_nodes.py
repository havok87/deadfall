"""The database and the agents share one exploration-node representation."""

from __future__ import annotations

import json
from typing import Any


def payload(node: dict[str, Any]) -> dict[str, Any]:
    value = node.get("payload", {})
    if isinstance(value, str):
        value = json.loads(value)
    return value if isinstance(value, dict) else {}


def text(node: dict[str, Any]) -> str:
    data = {**payload(node), **{k: v for k, v in node.items() if k != "payload"}}
    return str(data.get("text") or data.get("description") or data.get("summary") or "")


def hydrate(node: dict[str, Any]) -> dict[str, Any]:
    result = {**payload(node), **node}
    result["text"] = text(node)
    result.setdefault("description", result["text"])
    return result


def persisted_payload(node: dict[str, Any]) -> dict[str, Any]:
    result = dict(payload(node))
    metadata = {
        "id",
        "kind",
        "state",
        "exploration_id",
        "payload",
        "priority",
        "origin",
        "owner",
        "created_at",
        "updated_at",
        "blocked_reason",
        "delete_reason",
        "content_version",
        "cold_since_round",
        "lease_token",
        "lease_expires_at",
        "lease_heartbeat_at",
    }
    result.update({k: v for k, v in node.items() if k not in metadata and not k.startswith("_")})
    return result
