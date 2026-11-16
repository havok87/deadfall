"""Immutable parent checkpoints captured at the actual routed model boundary."""

from __future__ import annotations

import asyncio
import copy
from contextvars import ContextVar
import hashlib
import json
import logging
import time
from datetime import datetime, timezone

from deadfall.agent.run_context import current
from deadfall.db.connection import pool

log = logging.getLogger(__name__)
_capture_state = ContextVar("side_capture_state", default=None)
_last_run_id = 0


def capture_state(parent):
    global _last_run_id
    owner = asyncio.current_task()
    key = session_key(parent)
    state = _capture_state.get()
    if state is None or state["owner"] is not owner or state["key"] != key:
        _last_run_id = max(_last_run_id + 1, time.time_ns())
        state = {"owner": owner, "key": key, "run_id": _last_run_id, "version": 0}
        _capture_state.set(state)
    state["version"] += 1
    return state


async def lock_parent(conn, parent):
    from deadfall.db.lifecycle import lock_task, LifecycleConflict

    if parent.get("task_id"):
        task = await lock_task(conn, parent["task_id"], shared=True)
        if task["exploration_id"] != parent["exploration_id"]:
            raise LifecycleConflict("parent exploration changed")
        if parent.get("intent_id"):
            node = await conn.fetchrow("SELECT kind,state FROM exploration_nodes WHERE id=$1 AND exploration_id=$2 FOR SHARE", parent["intent_id"], parent["exploration_id"])
            if not node or node["kind"] != "intent" or node["state"] in ("stopped", "deleted"):
                raise LifecycleConflict("parent intent is stopped or unavailable")
    elif parent.get("conversation_id"):
        if not await conn.fetchval("SELECT id FROM conversations WHERE id=$1 FOR SHARE", parent["conversation_id"]):
            raise LifecycleConflict("parent conversation is unavailable")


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
    state = capture_state(parent)
    snapshot = {
        "parent": parent,
        "run_id": state["run_id"],
        "version": state["version"],
        "captured_at": datetime.now(timezone.utc).isoformat(),
        "model": model_info(profile),
        "request": {
            "messages": messages + ([_assistant(chunks)] if chunks else []),
            "system": system,
            "tools": tools or [],
            "max_tokens": max_tokens or profile.max_tokens,
        },
    }
    snapshot = copy.deepcopy(snapshot)
    try:
        async with pool().acquire() as conn, conn.transaction():
            await lock_parent(conn, parent)
            await conn.execute(
                "INSERT INTO side_question_sessions(session_key,conversation_id,task_id,exploration_id,intent_id,run_id,version,snapshot) "
                "VALUES($1,$2,$3,$4,$5,$6,$7,$8::jsonb) ON CONFLICT(session_key) DO UPDATE "
                "SET run_id=EXCLUDED.run_id,version=EXCLUDED.version,snapshot=EXCLUDED.snapshot "
                "WHERE (side_question_sessions.run_id,side_question_sessions.version)<(EXCLUDED.run_id,EXCLUDED.version)",
                session_key(parent), parent.get("conversation_id"), parent.get("task_id"),
                parent.get("exploration_id"), parent.get("intent_id"), snapshot["run_id"],
                snapshot["version"], json.dumps(snapshot),
            )
    except Exception:
        # Checkpoints are observability; inability to save one must not fail the parent.
        log.exception("could not save side-question checkpoint")


async def finish(messages):
    parent = parent_for_context(current.get())
    if not parent:
        return
    key = session_key(parent)
    state = capture_state(parent)
    try:
        async with pool().acquire() as conn, conn.transaction():
            await lock_parent(conn, parent)
            row = await conn.fetchrow("SELECT * FROM side_question_sessions WHERE session_key=$1 FOR UPDATE", key)
            if not row or row["run_id"] != state["run_id"] or row["version"] >= state["version"]:
                return
            snapshot = json.loads(row["snapshot"]) if isinstance(row["snapshot"], str) else copy.deepcopy(row["snapshot"])
            snapshot["request"]["messages"] = copy.deepcopy(messages)
            snapshot["captured_at"] = datetime.now(timezone.utc).isoformat()
            snapshot["version"] = state["version"]
            await conn.execute(
                "UPDATE side_question_sessions SET snapshot=$2::jsonb,version=$3 WHERE session_key=$1 AND run_id=$4 AND version<$3",
                key, json.dumps(snapshot), state["version"], state["run_id"],
            )
    except Exception:
        log.exception("could not finish side-question checkpoint")
