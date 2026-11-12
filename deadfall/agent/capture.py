from __future__ import annotations

import logging

from deadfall.agent.hooks import EventType, HookEvent, HookResult, HookRegistry
from deadfall.db.connection import pool

log = logging.getLogger("deadfall.agent.capture")


async def capture_tool_call(
    *,
    exploration_id: int,
    node_id: int | None,
    worker: str,
    tool: str,
    tool_use_id: str,
    is_error: bool,
    summary: str,
    detail: str,
    input_tokens: int,
    output_tokens: int,
    cache_read_tokens: int = 0,
    cache_write_tokens: int = 0,
) -> int:
    p = pool()
    row_id = await p.fetchval(
        "INSERT INTO activity "
        "(exploration_id, node_id, worker, kind, tool, tool_use_id, is_error, "
        "summary, detail, input_tokens, output_tokens, "
        "cache_read_tokens, cache_write_tokens) "
        "VALUES ($1, $2, $3, 'tool_call', $4, $5, $6, $7, $8, $9, $10, $11, $12) "
        "RETURNING id",
        exploration_id,
        node_id,
        worker,
        tool,
        tool_use_id,
        is_error,
        summary,
        detail,
        input_tokens,
        output_tokens,
        cache_read_tokens,
        cache_write_tokens,
    )
    return row_id


class CaptureHook:
    def __init__(
        self,
        exploration_id: int,
        worker: str = "",
        node_id: int | None = None,
    ) -> None:
        self._exploration_id = exploration_id
        self._worker = worker
        self._node_id = node_id
        self._pending_input_tokens: int = 0
        self._pending_output_tokens: int = 0

    def register(self, registry: HookRegistry) -> None:
        registry.on(EventType.POST_TOOL_USE, self._on_post_tool_use)

    def _on_post_tool_use(self, event: HookEvent) -> HookResult:
        import asyncio

        asyncio.ensure_future(
            capture_tool_call(
                exploration_id=self._exploration_id,
                node_id=self._node_id,
                worker=self._worker,
                tool=event.tool_name,
                tool_use_id="",
                is_error=event.is_error,
                summary=event.tool_name,
                detail=str(event.result)[:500] if event.result else "",
                input_tokens=self._pending_input_tokens,
                output_tokens=self._pending_output_tokens,
            )
        )
        self._pending_input_tokens = 0
        self._pending_output_tokens = 0
        return HookResult()

    def record_tokens(self, input_tokens: int, output_tokens: int) -> None:
        self._pending_input_tokens += input_tokens
        self._pending_output_tokens += output_tokens
