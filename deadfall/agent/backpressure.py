"""AIMD adaptive concurrency controller for per-task worker pools."""

from __future__ import annotations

import asyncio
import logging
import time
from contextlib import asynccontextmanager

log = logging.getLogger("deadfall.agent.backpressure")


class AdaptiveConcurrencyController:
    """Dynamic concurrency gate with AIMD (multiplicative decrease / additive increase)."""

    def __init__(
        self,
        max_workers: int,
        *,
        min_workers: int = 1,
        recovery_interval_seconds: float = 60.0,
    ) -> None:
        self.max_workers = max(1, int(max_workers))
        self.min_workers = max(1, min(int(min_workers), self.max_workers))
        self.recovery_interval_seconds = max(0.01, float(recovery_interval_seconds))
        self._limit = self.max_workers
        self._in_use = 0
        self._cond = asyncio.Condition()
        self._last_backpressure_ts = 0.0
        self._last_increase_ts = time.monotonic()

    @property
    def limit(self) -> int:
        return self._limit

    @property
    def in_use(self) -> int:
        return self._in_use

    async def set_max(self, new_max: int) -> None:
        async with self._cond:
            self.max_workers = max(1, int(new_max))
            self.min_workers = min(self.min_workers, self.max_workers)
            if self._limit > self.max_workers:
                self._limit = self.max_workers
            self._cond.notify_all()

    async def signal_backpressure(self, reason: str = "") -> int:
        """Multiplicatively halve active concurrency on LLM 429 / breaker / heavy pacing."""
        async with self._cond:
            self._last_backpressure_ts = time.monotonic()
            new_limit = max(self.min_workers, self._limit // 2)
            if new_limit != self._limit:
                log.info(
                    "adaptive concurrency decreased %d -> %d (%s)",
                    self._limit,
                    new_limit,
                    reason or "backpressure",
                )
                self._limit = new_limit
            return self._limit

    async def record_clean_completion(self) -> int:
        """Additively recover +1 slot after recovery_interval_seconds without backpressure."""
        async with self._cond:
            now = time.monotonic()
            if (
                self._limit < self.max_workers
                and (now - self._last_backpressure_ts) >= self.recovery_interval_seconds
                and (now - self._last_increase_ts) >= self.recovery_interval_seconds
            ):
                self._limit = min(self.max_workers, self._limit + 1)
                self._last_increase_ts = now
                log.info("adaptive concurrency recovered to %d/%d", self._limit, self.max_workers)
                self._cond.notify_all()
            return self._limit

    async def acquire(self) -> None:
        async with self._cond:
            while self._in_use >= self._limit:
                await self._cond.wait()
            self._in_use += 1

    async def release(self) -> None:
        async with self._cond:
            self._in_use = max(0, self._in_use - 1)
            self._cond.notify_all()

    @asynccontextmanager
    async def slot(self):
        await self.acquire()
        try:
            yield
        finally:
            await self.release()
