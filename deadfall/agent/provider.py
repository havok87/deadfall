from __future__ import annotations

import logging
from typing import Any, AsyncIterator

from deadfall.llmpool.pool import LLMPool
from deadfall.llmpool.provider import Chunk

log = logging.getLogger("deadfall.agent.provider")

_EXHAUSTION_ERRORS = ("rate_limit", "quota_exceeded", "insufficient_quota", "429")


class AgentProvider:
    def __init__(
        self,
        pool: LLMPool,
        profile_chain: list[int],
        session_header_key: str = "",
    ) -> None:
        self._pool = pool
        self._profile_chain = profile_chain
        self._current_index = 0
        self._session_header_key = session_header_key
        self._consecutive_failures = 0

    @property
    def current_profile(self) -> int | None:
        if not self._profile_chain:
            return None
        return self._profile_chain[self._current_index]

    def _rotate(self) -> bool:
        if self._current_index + 1 < len(self._profile_chain):
            self._current_index += 1
            self._consecutive_failures = 0
            log.info("rotated to profile index %d (id=%s)", self._current_index, self.current_profile)
            return True
        return False

    async def complete(
        self,
        messages: list[dict[str, Any]],
        **kwargs: Any,
    ) -> AsyncIterator[Chunk]:
        preferred = str(self.current_profile) if self.current_profile is not None else None
        try:
            async for chunk in self._pool.complete(messages, preferred=preferred, **kwargs):
                yield chunk
            self._consecutive_failures = 0
        except Exception as exc:
            self._consecutive_failures += 1
            exc_text = str(exc).lower()
            is_exhaustion = any(marker in exc_text for marker in _EXHAUSTION_ERRORS)
            if is_exhaustion or self._consecutive_failures >= 3:
                if self._rotate():
                    async for chunk in self._pool.complete(
                        messages,
                        preferred=str(self.current_profile),
                        **kwargs,
                    ):
                        yield chunk
                    return
            raise
