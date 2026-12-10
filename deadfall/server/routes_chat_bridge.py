"""Admin API routes for Inbound Chat Bridge (PARITY-032)."""

from __future__ import annotations

import time
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query

from deadfall.chatbridge.service import get_bridge
from deadfall.chatbridge.telegram import TelegramBotClient, safe_telegram_error
from deadfall.db.connection import pool
from deadfall.db.records import decoded, delete, get, insert, update
from deadfall.server.auth import require_auth, require_permission

router = APIRouter(prefix="/api/chat-bridge", tags=["chat-bridge"], dependencies=[Depends(require_auth)])
_MASK = "__masked__"


def _config_dto(row: dict[str, Any] | None) -> dict[str, Any]:
    bridge = get_bridge()
    if not row:
        return {
            "kind": "telegram",
            "enabled": False,
            "bot_token": "",
            "token_set": False,
            "base_url": "https://api.telegram.org",
            "poll_interval_seconds": 2,
            "default_agent_key": "mainagent",
            "allow_approvals": True,
            "last_update_id": 0,
            "last_poll_at": None,
            "last_error": "",
            "running": bool(bridge and bridge.running),
        }
    token = row.get("bot_token") or ""
    return {
        "id": row["id"],
        "kind": row["kind"],
        "enabled": bool(row.get("enabled")),
        "bot_token": _MASK if token else "",
        "token_set": bool(token),
        "base_url": row.get("base_url") or "https://api.telegram.org",
        "poll_interval_seconds": int(row.get("poll_interval_seconds") or 2),
        "default_agent_key": row.get("default_agent_key") or "mainagent",
        "allow_approvals": bool(row.get("allow_approvals", True)),
        "last_update_id": int(row.get("last_update_id") or 0),
        "last_poll_at": row.get("last_poll_at"),
        "last_error": row.get("last_error") or "",
        "running": bool(bridge and bridge.running and row.get("enabled") and token),
    }


@router.get("/config")
async def get_config() -> dict[str, Any]:
    row = await pool().fetchrow("SELECT * FROM chat_bridge_configs WHERE kind = 'telegram'")
    return _config_dto(decoded(row) if row else None)


@router.put("/config", dependencies=[Depends(require_permission("system:admin"))])
async def save_config(body: dict[str, Any]) -> dict[str, Any]:
    existing_raw = await pool().fetchrow("SELECT * FROM chat_bridge_configs WHERE kind = 'telegram'")
    existing = decoded(existing_raw) if existing_raw else None

    raw_token = body.get("bot_token")
    if raw_token is None or raw_token == _MASK:
        token = (existing or {}).get("bot_token", "")
    else:
        token = str(raw_token).strip()

    base_url = str(body.get("base_url", (existing or {}).get("base_url", "https://api.telegram.org")) or "").strip()
    if not base_url:
        base_url = "https://api.telegram.org"
    try:
        TelegramBotClient(token or "placeholder", base_url=base_url)
    except ValueError as exc:
        raise HTTPException(400, str(exc)) from exc

    interval = max(1, min(int(body.get("poll_interval_seconds", (existing or {}).get("poll_interval_seconds", 2))), 60))
    enabled = bool(body.get("enabled", (existing or {}).get("enabled", False)))
    allow_approvals = bool(body.get("allow_approvals", (existing or {}).get("allow_approvals", True)))
    agent_key = str(body.get("default_agent_key", (existing or {}).get("default_agent_key", "mainagent")) or "mainagent").strip()

    data = {
        "kind": "telegram",
        "enabled": enabled,
        "bot_token": token,
        "base_url": base_url,
        "poll_interval_seconds": interval,
        "default_agent_key": agent_key,
        "allow_approvals": allow_approvals,
    }
    if existing:
        row = await update("chat_bridge_configs", existing["id"], data)
    else:
        row = await insert("chat_bridge_configs", data)

    bridge = get_bridge()
    if bridge is not None:
        bridge.reload()
    return _config_dto(row)


@router.post("/test")
async def test_bridge(body: dict[str, Any]) -> dict[str, Any]:
    existing_raw = await pool().fetchrow("SELECT * FROM chat_bridge_configs WHERE kind = 'telegram'")
    existing = decoded(existing_raw) if existing_raw else {}
    raw_token = body.get("bot_token")
    token = existing.get("bot_token", "") if (not raw_token or raw_token == _MASK) else str(raw_token).strip()
    base_url = str(body.get("base_url") or existing.get("base_url") or "https://api.telegram.org").strip()
    if not token:
        raise HTTPException(400, "bot_token is required")
    started = time.monotonic()
    try:
        me = await TelegramBotClient(token, base_url=base_url).get_me()
        return {
            "ok": True,
            "username": me.get("username", ""),
            "bot_name": me.get("first_name", ""),
            "bot_id": me.get("id"),
            "latency_ms": int((time.monotonic() - started) * 1000),
        }
    except Exception as exc:
        return {
            "ok": False,
            "error": safe_telegram_error(exc, token),
            "latency_ms": int((time.monotonic() - started) * 1000),
        }


@router.get("/users")
async def list_users() -> dict[str, Any]:
    rows = await pool().fetch("SELECT * FROM chat_bridge_users ORDER BY id DESC")
    return {"users": [decoded(r) for r in rows]}


@router.post("/users", status_code=201)
async def create_user(body: dict[str, Any]) -> dict[str, Any]:
    ext_uid = str(body.get("external_user_id") or "").strip()
    if not ext_uid:
        raise HTTPException(400, "external_user_id is required")
    role = str(body.get("role") or "operator").strip().lower()
    if role not in ("admin", "operator", "viewer"):
        raise HTTPException(400, "invalid role")
    status = str(body.get("status") or "approved").strip().lower()
    if status not in ("pending", "approved", "blocked"):
        raise HTTPException(400, "invalid status")
    row = await pool().fetchrow(
        "INSERT INTO chat_bridge_users(kind, external_user_id, external_chat_id, username, display_name, role, status) "
        "VALUES('telegram', $1, $2, $3, $4, $5, $6) "
        "ON CONFLICT(kind, external_user_id) DO UPDATE SET "
        "external_chat_id = COALESCE(NULLIF(EXCLUDED.external_chat_id,''), chat_bridge_users.external_chat_id), "
        "username = COALESCE(NULLIF(EXCLUDED.username,''), chat_bridge_users.username), "
        "display_name = COALESCE(NULLIF(EXCLUDED.display_name,''), chat_bridge_users.display_name), "
        "role = EXCLUDED.role, status = EXCLUDED.status, updated_at = now() RETURNING *",
        ext_uid,
        str(body.get("external_chat_id") or "").strip(),
        str(body.get("username") or "").strip(),
        str(body.get("display_name") or "").strip(),
        role,
        status,
    )
    return decoded(row)


@router.patch("/users/{uid}")
async def patch_user(uid: int, body: dict[str, Any]) -> dict[str, Any]:
    current = await get("chat_bridge_users", uid)
    if not current:
        raise HTTPException(404, "chat bridge user not found")
    changes: dict[str, Any] = {}
    if "role" in body:
        role = str(body["role"] or "").strip().lower()
        if role not in ("admin", "operator", "viewer"):
            raise HTTPException(400, "invalid role")
        changes["role"] = role
    if "status" in body:
        status = str(body["status"] or "").strip().lower()
        if status not in ("pending", "approved", "blocked"):
            raise HTTPException(400, "invalid status")
        changes["status"] = status
    for field in ("username", "display_name", "external_chat_id"):
        if field in body:
            changes[field] = str(body[field] or "").strip()
    if not changes:
        return current
    return await update("chat_bridge_users", uid, changes)


@router.delete("/users/{uid}")
async def delete_user(uid: int) -> dict[str, Any]:
    if not await delete("chat_bridge_users", uid):
        raise HTTPException(404, "chat bridge user not found")
    return {"ok": True, "deleted": uid}


@router.get("/messages")
async def list_messages(limit: int = Query(100, ge=1, le=500)) -> dict[str, Any]:
    rows = await pool().fetch("SELECT * FROM chat_bridge_messages ORDER BY id DESC LIMIT $1", limit)
    return {"messages": [decoded(r) for r in rows]}


@router.post("/notify-approval/{pending_id}")
async def push_approval(pending_id: int) -> dict[str, Any]:
    row = await get("intercept_pending", pending_id)
    if not row:
        raise HTTPException(404, "pending approval not found")
    bridge = get_bridge()
    if not bridge:
        raise HTTPException(503, "chat bridge service not initialized")
    sent = await bridge.notify_approval(row)
    return {"ok": True, "sent": sent}
