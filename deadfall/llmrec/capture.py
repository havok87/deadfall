from __future__ import annotations
import asyncio
import hashlib
import json
import time
from contextvars import ContextVar
from dataclasses import dataclass, field
from typing import Any
from deadfall.db.connection import pool
from deadfall.db.records import insert, decoded

metered_attempts: ContextVar[list[int] | None] = ContextVar("metered_attempts", default=None)


@dataclass
class LLMCallRecord:
    timestamp: float = field(default_factory=time.time)
    profile_id: int = 0
    model: str = ""
    messages_hash: str = ""
    request_tokens: int = 0
    response_tokens: int = 0
    response_text: str = ""
    tool_calls: list[dict[str, Any]] = field(default_factory=list)
    duration_ms: int = 0
    is_error: bool = False
    task_id: int | None = None
    profile_name: str = ""
    session_id: str = ""
    worker: str = ""
    request_body: str = ""
    raw_request: str = ""
    raw_response: str = ""


def hash_messages(messages):
    return hashlib.sha256(json.dumps(messages, sort_keys=True, default=str).encode()).hexdigest()[:16]


async def record_llm_call(record):
    await insert(
        "llm_records",
        {
            "model": record.model,
            "profile_name": record.profile_name,
            "task_id": str(record.task_id) if record.task_id else None,
            "session_id": record.session_id,
            "worker": record.worker,
            "input_tokens": record.request_tokens,
            "output_tokens": record.response_tokens,
            "cache_read": 0,
            "cache_write": 0,
            "latency_ms": record.duration_ms,
            "status": "error" if record.is_error else "ok",
            "request_body": record.request_body,
            "response_body": record.response_text,
            "raw_request": record.raw_request,
            "raw_response": record.raw_response,
        },
    )


async def list_llm_records(*, task_id=None, limit=50):
    return [
        decoded(r)
        for r in await pool().fetch(
            "SELECT * FROM llm_records WHERE ($1::text IS NULL OR task_id=$1) ORDER BY id DESC LIMIT $2",
            str(task_id) if task_id else None,
            limit,
        )
    ]


async def meter(profile, messages, system, tools, chunks, started, error, *, wire=None):
    from deadfall.agent.run_context import current, activity
    from deadfall.db.settings import get_setting

    ctx = current.get()
    if ctx is None:
        return
    input_tokens = sum(c.input_tokens for c in chunks)
    output_tokens = sum(c.output_tokens for c in chunks)
    budget = ctx.budget_meter or ctx.budget_ledger
    if budget:
        budget.record(input_tokens + output_tokens)
        attempts = metered_attempts.get()
        if attempts is not None:
            attempts[0] += 1
    cache_read = sum(getattr(c, "cache_read_tokens", 0) for c in chunks)
    cache_write = sum(getattr(c, "cache_write_tokens", 0) for c in chunks)
    data = {
        "task_id": str(ctx.task_id) if ctx.task_id else None,
        "exploration_id": ctx.exploration_id,
        "worker": ctx.agent_key,
        "profile_name": profile.name,
        "model": profile.model,
        "latency_ms": int((time.monotonic() - started) * 1000),
        "input_tokens": input_tokens,
        "output_tokens": output_tokens,
        "cache_read": cache_read,
        "cache_write": cache_write,
        "status": "error" if error else "ok",
        "usage_semantics": "normalized_v1",
    }
    await insert("llm_usage", data)
    from deadfall.llmrec.context_telemetry import record_context_telemetry

    await record_context_telemetry(
        profile,
        system,
        tools,
        messages,
        input_tokens=input_tokens,
        output_tokens=output_tokens,
        cache_read_tokens=cache_read,
        cache_write_tokens=cache_write,
        status=data["status"],
        ctx=ctx,
    )
    response_text = "".join(getattr(chunk, "delta_text", "") or "" for chunk in chunks)
    if ctx.agent_key != "sidequestion":
        await activity(
            "result",
            summary=response_text,
            detail=response_text,
            input_tokens=input_tokens,
            output_tokens=output_tokens,
            cache_read_tokens=cache_read,
            cache_write_tokens=cache_write,
            is_error=bool(error),
        )
    if await get_setting("llm_record", False):
        data.pop("exploration_id")
        data.update(
            session_id=ctx.session_id,
            error=str(error or ""),
            request_body=json.dumps({"messages": messages, "system": system, "tools": tools}, default=str),
            response_body=json.dumps([vars(c) for c in chunks], default=str),
            raw_request=wire.raw_request if wire else "",
            raw_response=wire.raw_response if wire else "",
        )
        await insert("llm_records", data)
    if error and not isinstance(error, asyncio.CancelledError) and budget and budget.exhausted and not ctx.budget_wrapup:
        # A failed attempt is a metered turn too. Raising from this boundary
        # prevents the existing retry loop from consuming another budgeted call.
        from deadfall.agent.budget import BudgetReached

        raise BudgetReached("model budget reached after failed attempt")
