"""LLM context size telemetry and summary aggregation (PARITY-010)."""

from __future__ import annotations

import json
import logging
import os
from typing import Any

from deadfall.llmpool.cache import split_system_prompt

log = logging.getLogger("deadfall.llmrec.context_telemetry")


def telemetry_enabled() -> bool:
    # Context telemetry is ON by default (#499); explicit 0/false/off disables it.
    for name in ("DEADFALL_CONTEXT_TELEMETRY", "ARTEX_CONTEXT_TELEMETRY"):
        val = os.environ.get(name)
        if val is not None:
            return val.strip().lower() not in ("0", "false", "off", "no")
    return True


def _utf8_len(value: Any) -> int:
    if isinstance(value, str):
        return len(value.encode("utf-8", "replace"))
    return len(json.dumps(value, default=str, ensure_ascii=False).encode("utf-8", "replace"))


def measure_context(system: str, tools: list[dict[str, Any]] | None, messages: list[dict[str, Any]]) -> dict[str, int]:
    """Measure per-section request byte sizes without storing any prompt content."""
    static_sys, dynamic_sys = split_system_prompt(system or "")
    tools_list = list(tools or [])
    msgs = list(messages or [])

    user_bytes = 0
    assistant_bytes = 0
    tool_result_bytes = 0
    total_msg_bytes = 0
    last_msg_bytes = 0

    for msg in msgs:
        msg_size = _utf8_len(msg)
        total_msg_bytes += msg_size
        last_msg_bytes = msg_size
        role = str(msg.get("role", "")).lower()
        content = msg.get("content")
        if role == "assistant":
            assistant_bytes += msg_size
        elif role == "tool":
            tool_result_bytes += msg_size
            user_bytes += msg_size
        elif role == "user":
            if isinstance(content, list):
                tr_size = sum(
                    _utf8_len(block)
                    for block in content
                    if isinstance(block, dict) and block.get("type") == "tool_result"
                )
                tool_result_bytes += tr_size
                user_bytes += max(0, msg_size - tr_size)
            else:
                user_bytes += msg_size

    return {
        "system_static_bytes": _utf8_len(static_sys),
        "system_dynamic_bytes": _utf8_len(dynamic_sys),
        "tools_bytes": _utf8_len(tools_list) if tools_list else 0,
        "tools_count": len(tools_list),
        "messages_bytes": total_msg_bytes,
        "messages_count": len(msgs),
        "user_bytes": user_bytes,
        "assistant_bytes": assistant_bytes,
        "tool_result_bytes": tool_result_bytes,
        "last_message_bytes": last_msg_bytes,
    }


async def record_context_telemetry(
    profile: Any,
    system: str,
    tools: list[dict[str, Any]] | None,
    messages: list[dict[str, Any]],
    *,
    input_tokens: int,
    output_tokens: int,
    cache_read_tokens: int,
    cache_write_tokens: int,
    status: str,
    ctx: Any,
) -> None:
    if not telemetry_enabled():
        return
    try:
        from deadfall.db.records import insert

        metrics = measure_context(system, tools, messages)
        await insert(
            "llm_context",
            {
                "task_id": str(ctx.task_id) if ctx and ctx.task_id else None,
                "exploration_id": getattr(ctx, "exploration_id", None) if ctx else None,
                "worker": getattr(ctx, "agent_key", "") if ctx else "",
                "profile_name": getattr(profile, "name", ""),
                "model": getattr(profile, "model", ""),
                **metrics,
                "input_tokens": int(input_tokens or 0),
                "output_tokens": int(output_tokens or 0),
                "cache_read_tokens": int(cache_read_tokens or 0),
                "cache_write_tokens": int(cache_write_tokens or 0),
                "status": status,
            },
        )
    except Exception:
        log.debug("could not record llm_context telemetry", exc_info=True)


async def context_summary(*, task_id: str | None = None, hours: int = 24) -> dict[str, Any]:
    """Aggregate input percentiles, section shares, cache ratios, and top tasks."""
    from deadfall.db.connection import pool

    hours = max(1, min(int(hours or 24), 24 * 90))
    db = pool()
    where = "ts >= now() - ($1::int * interval '1 hour') AND ($2::text IS NULL OR task_id=$2)"
    totals = await db.fetchrow(
        f"""SELECT
            count(*)::bigint AS calls,
            coalesce(sum(input_tokens),0)::bigint AS input_tokens,
            coalesce(sum(output_tokens),0)::bigint AS output_tokens,
            coalesce(sum(cache_read_tokens),0)::bigint AS cache_read_tokens,
            coalesce(sum(cache_write_tokens),0)::bigint AS cache_write_tokens,
            coalesce(percentile_cont(0.50) WITHIN GROUP (ORDER BY input_tokens),0)::bigint AS p50_input_tokens,
            coalesce(percentile_cont(0.90) WITHIN GROUP (ORDER BY input_tokens),0)::bigint AS p90_input_tokens,
            coalesce(percentile_cont(0.99) WITHIN GROUP (ORDER BY input_tokens),0)::bigint AS p99_input_tokens,
            coalesce(sum(system_static_bytes),0)::bigint AS system_static_bytes,
            coalesce(sum(system_dynamic_bytes),0)::bigint AS system_dynamic_bytes,
            coalesce(sum(tools_bytes),0)::bigint AS tools_bytes,
            coalesce(sum(user_bytes),0)::bigint AS user_bytes,
            coalesce(sum(assistant_bytes),0)::bigint AS assistant_bytes,
            coalesce(sum(tool_result_bytes),0)::bigint AS tool_result_bytes
        FROM llm_context WHERE {where}""",
        hours,
        task_id or None,
    )
    t = dict(totals) if totals else {}
    total_bytes = sum(
        int(t.get(k, 0) or 0)
        for k in (
            "system_static_bytes",
            "system_dynamic_bytes",
            "tools_bytes",
            "user_bytes",
            "assistant_bytes",
            "tool_result_bytes",
        )
    )
    section_shares = {
        name: round(int(t.get(f"{name}_bytes", 0) or 0) / total_bytes, 4) if total_bytes > 0 else 0.0
        for name in ("system_static", "system_dynamic", "tools", "user", "assistant", "tool_result")
    }
    by_worker_model = await db.fetch(
        f"""SELECT worker, model,
            count(*)::bigint AS calls,
            coalesce(sum(input_tokens),0)::bigint AS input_tokens,
            coalesce(sum(cache_read_tokens),0)::bigint AS cache_read_tokens,
            CASE WHEN coalesce(sum(input_tokens),0) > 0
                 THEN round((sum(cache_read_tokens)::numeric / sum(input_tokens)::numeric), 4)::float8
                 ELSE 0.0 END AS cache_read_ratio
        FROM llm_context WHERE {where}
        GROUP BY worker, model ORDER BY input_tokens DESC LIMIT 30""",
        hours,
        task_id or None,
    )
    top_tasks = await db.fetch(
        f"""SELECT task_id,
            count(*)::bigint AS calls,
            coalesce(sum(input_tokens),0)::bigint AS input_tokens,
            coalesce(sum(cache_read_tokens),0)::bigint AS cache_read_tokens
        FROM llm_context WHERE {where} AND task_id IS NOT NULL
        GROUP BY task_id ORDER BY input_tokens DESC LIMIT 20""",
        hours,
        task_id or None,
    )
    inp = int(t.get("input_tokens", 0) or 0)
    cr = int(t.get("cache_read_tokens", 0) or 0)
    return {
        "enabled": telemetry_enabled(),
        "window_hours": hours,
        "task_id": task_id,
        "calls": int(t.get("calls", 0) or 0),
        "input_tokens": inp,
        "output_tokens": int(t.get("output_tokens", 0) or 0),
        "cache_read_tokens": cr,
        "cache_write_tokens": int(t.get("cache_write_tokens", 0) or 0),
        "cache_read_ratio": round(cr / inp, 4) if inp > 0 else 0.0,
        "percentiles": {
            "p50": int(t.get("p50_input_tokens", 0) or 0),
            "p90": int(t.get("p90_input_tokens", 0) or 0),
            "p99": int(t.get("p99_input_tokens", 0) or 0),
        },
        "section_shares": section_shares,
        "by_worker_model": [dict(r) for r in by_worker_model],
        "top_tasks": [dict(r) for r in top_tasks],
    }
