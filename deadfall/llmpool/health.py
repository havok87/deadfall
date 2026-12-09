from __future__ import annotations

import time
from dataclasses import dataclass, field
from enum import Enum


class BreakerState(Enum):
    CLOSED = "closed"
    OPEN = "open"
    HALF_OPEN = "half_open"


@dataclass
class CircuitBreaker:
    threshold: int = 5
    cooldown_seconds: float = 30.0
    fixed_cooldown_seconds: float = 0.0
    _consecutive_failures: int = field(default=0, init=False, repr=False)
    _open_until: float = field(default=0.0, init=False, repr=False)
    _trips: int = field(default=0, init=False, repr=False)
    _probe_in_flight: bool = field(default=False, init=False, repr=False)

    @property
    def state(self) -> BreakerState:
        if self._consecutive_failures < self.threshold:
            return BreakerState.CLOSED
        if time.monotonic() < self._open_until:
            return BreakerState.OPEN
        return BreakerState.HALF_OPEN

    @property
    def available(self) -> bool:
        return self.state != BreakerState.OPEN

    def record_success(self) -> None:
        self._consecutive_failures = 0
        self._open_until = 0.0
        self._trips = 0

    def record_failure(self) -> None:
        self._consecutive_failures += 1
        if self._consecutive_failures >= self.threshold:
            self.trip()

    def trip(self) -> None:
        """Open immediately for a deterministic provider/account failure."""
        self._consecutive_failures = self.threshold
        self._trips += 1
        cooldown = self.fixed_cooldown_seconds or self.cooldown_seconds * 2 ** min(self._trips - 1, 5)
        self._open_until = time.monotonic() + cooldown

    def claim_probe(self) -> bool:
        if self._probe_in_flight:
            return False
        self._probe_in_flight = True
        return True

    def release_probe(self) -> None:
        self._probe_in_flight = False

    def reset(self) -> None:
        self._consecutive_failures = 0
        self._open_until = 0.0
        self._trips = 0
        self._probe_in_flight = False
