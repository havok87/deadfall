from __future__ import annotations

import logging
from typing import Any

from deadfall.db.connection import pool
from deadfall.db.sanitize import text, json_text

log = logging.getLogger("deadfall.llmrec")


async def record_usage(
    *,
    exploration_id: int,
    node_id: int | None = None,
    worker: str = "",
    kind: str = "",
    tool: str = "",
    tool_use_id: str = "",
    is_error: bool = False,
    summary: str = "",
    detail: str = "",
    metadata: dict[str, Any] | None = None,
    input_tokens: int = 0,
    output_tokens: int = 0,
    cache_read_tokens: int = 0,
    cache_write_tokens: int = 0,
    main_seg: int | None = None,
) -> int:
    p = pool()
    row_id = await p.fetchval(
        "INSERT INTO activity "
        "(exploration_id, node_id, worker, kind, tool, tool_use_id, is_error, "
        "summary, detail, metadata, input_tokens, output_tokens, "
        "cache_read_tokens, cache_write_tokens, main_seg) "
        "VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15) "
        "RETURNING id",
        exploration_id,
        node_id,
        text(worker),
        text(kind),
        text(tool),
        text(tool_use_id),
        is_error,
        text(summary),
        text(detail),
        json_text(metadata or {}),
        input_tokens,
        output_tokens,
        cache_read_tokens,
        cache_write_tokens,
        main_seg,
    )
    return row_id


async def record_conversation_activity(
    *,
    conversation_id: int,
    worker: str = "",
    kind: str = "",
    tool: str = "",
    tool_use_id: str = "",
    is_error: bool = False,
    summary: str = "",
    detail: str = "",
    input_tokens: int = 0,
    output_tokens: int = 0,
    cache_read_tokens: int = 0,
    cache_write_tokens: int = 0,
) -> int:
    p = pool()
    return await p.fetchval(
        "INSERT INTO conversation_activities "
        "(conversation_id, worker, kind, tool, tool_use_id, is_error, "
        "summary, detail, input_tokens, output_tokens, cache_read_tokens, cache_write_tokens) "
        "VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12) RETURNING id",
        conversation_id,
        text(worker),
        text(kind),
        text(tool),
        text(tool_use_id),
        is_error,
        text(summary),
        text(detail),
        input_tokens,
        output_tokens,
        cache_read_tokens,
        cache_write_tokens,
    )


async def daily_token_usage(days: int = 30) -> list[dict[str, Any]]:
    p = pool()
    rows = await p.fetch(
        "SELECT to_char(created_at AT TIME ZONE 'UTC','YYYY-MM-DD') AS date, "
        "SUM(input_tokens) AS input_tokens, "
        "SUM(output_tokens) AS output_tokens, "
        "SUM(cache_read_tokens) AS cache_read_tokens, "
        "SUM(cache_write_tokens) AS cache_write_tokens "
        "FROM activity "
        "WHERE kind='result' AND created_at > now() - interval '1 day' * $1 "
        "GROUP BY 1 ORDER BY 1",
        days,
    )
    from datetime import datetime, timezone, timedelta
    from deadfall.db.usage_views import archived_buckets, merge

    result = merge(rows, await archived_buckets("legacy_token_daily"), ("date",))
    cutoff = (datetime.now(timezone.utc) - timedelta(days=days)).date().isoformat()
    return sorted([r for r in result if r["date"] >= cutoff], key=lambda r: r["date"])
