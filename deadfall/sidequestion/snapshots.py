"""Immutable parent checkpoints captured at the actual routed model boundary."""

from __future__ import annotations

import hashlib
import json
import logging
import time
from datetime import datetime, timezone

from deadfall.agent.run_context import current
from deadfall.db.connection import pool
from deadfall.db.records import get

log = logging.getLogger(__name__)


def parent_for_context(ctx):
    if ctx is None or ctx.agent_key in ("sidequestion", "compactor", "planner"):
        return None
    if ctx.task_id and ctx.exploration_id and ctx.agent_key in ("mainagent", "worker"):
        if ctx.agent_key == "worker" and not ctx.intent_id:
            return None
        return {
            "task_id": ctx.task_id,
            "exploration_id": ctx.exploration_id,
            **({"intent_id": ctx.intent_id} if ctx.intent_id else {}),
        }
    if ctx.conversation_id:
        return {"conversation_id": ctx.conversation_id}
    return None


def session_key(parent):
    if parent.get("conversation_id"):
        return f"conv-{parent['conversation_id']}"
    prefix = f"task-{parent['task_id']}-exp-{parent['exploration_id']}"
    return prefix + (f"-worker-i{parent['intent_id']}" if parent.get("intent_id") else "-main")


def model_info(profile):
    values = [
        profile.kind.value,
        profile.base_url,
        profile.model,
        profile.thinking_type,
        profile.reasoning_effort,
        profile.streaming,
        profile.max_tokens_field,
        profile.session_header_key,
    ]
    raw = json.dumps(values, ensure_ascii=False, separators=(",", ":"))
    for character, escape in (
        ("&", "\\u0026"),
        ("<", "\\u003c"),
        (">", "\\u003e"),
        ("\u2028", "\\u2028"),
        ("\u2029", "\\u2029"),
    ):
        raw = raw.replace(character, escape)
    return {
        "profile_id": profile.id or 0,
        "name": profile.name,
        "format": profile.kind.value,
        "model": profile.model,
        "identity": hashlib.sha256(raw.encode()).hexdigest(),
        "streaming": profile.streaming,
        "window_tokens": getattr(profile, "context_window", 200000),
    }


def _assistant(chunks):
    text, thinking, calls = "", "", {}
    for chunk in chunks:
        text += chunk.delta_text
        thinking += chunk.thinking
        if chunk.tool_name or chunk.tool_use_id or chunk.tool_input_json:
            item = calls.setdefault(chunk.tool_index or 0, {"id": "", "name": "", "json": ""})
            item["id"] = chunk.tool_use_id or item["id"]
            item["name"] = chunk.tool_name or item["name"]
            item["json"] += chunk.tool_input_json
    blocks = [{"type": "text", "text": text}] if text else []
    if thinking:
        blocks.append({"type": "text", "text": "[Reasoning]\n" + thinking})
    for item in calls.values():
        try:
            params = json.loads(item["json"] or "{}")
        except ValueError:
            params = {"incomplete_arguments": item["json"]}
        blocks.append({"type": "tool_use", "id": item["id"], "name": item["name"], "input": params})
    return {"role": "assistant", "content": blocks or text}


async def checkpoint(profile, messages, system="", tools=None, max_tokens=None, *, chunks=None):
    parent = parent_for_context(current.get())
    if not parent:
        return
    snapshot = {
        "parent": parent,
        "run_id": time.time_ns(),
        "version": 1,
        "captured_at": datetime.now(timezone.utc).isoformat(),
        "model": model_info(profile),
        "request": {
            "messages": messages + ([_assistant(chunks)] if chunks else []),
            "system": system,
            "tools": tools or [],
            "max_tokens": max_tokens or profile.max_tokens,
        },
    }
    try:
        await pool().execute(
            "INSERT INTO side_question_sessions(session_key,conversation_id,task_id,exploration_id,intent_id,run_id,version,snapshot) "
            "VALUES($1,$2,$3,$4,$5,$6,1,$7::jsonb) ON CONFLICT(session_key) DO UPDATE "
            "SET run_id=EXCLUDED.run_id,version=side_question_sessions.version+1,snapshot=EXCLUDED.snapshot",
            session_key(parent),
            parent.get("conversation_id"),
            parent.get("task_id"),
            parent.get("exploration_id"),
            parent.get("intent_id"),
            snapshot["run_id"],
            json.dumps(snapshot),
        )
    except Exception:
        # Checkpoints are observability; inability to save one must not fail the parent.
        log.exception("could not save side-question checkpoint")


async def finish(messages):
    parent = parent_for_context(current.get())
    if not parent:
        return
    key = session_key(parent)
    try:
        row = await get("side_question_sessions", key, key_column="session_key")
        if not row:
            return
        snapshot = row["snapshot"]
        if isinstance(snapshot, str):
            snapshot = json.loads(snapshot)
        snapshot["request"]["messages"] = messages
        snapshot["captured_at"] = datetime.now(timezone.utc).isoformat()
        await pool().execute(
            "UPDATE side_question_sessions SET snapshot=$2::jsonb,version=version+1 WHERE session_key=$1",
            key,
            json.dumps(snapshot),
        )
    except Exception:
        log.exception("could not finish side-question checkpoint")
