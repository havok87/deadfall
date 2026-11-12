from __future__ import annotations

import random as _random
from dataclasses import dataclass

MODES = ("off", "fixed", "jitter", "increment")


@dataclass(frozen=True)
class PacingPolicy:
    mode: str = "off"
    base_ms: int = 0
    jitter_ms: int = 0
    increment_ms: int = 0
    max_ms: int = 0

    @property
    def active(self) -> bool:
        return self.mode in ("fixed", "jitter", "increment") and (
            self.base_ms > 0 or self.increment_ms > 0 or self.jitter_ms > 0
        )


def parse_policy(raw: dict) -> PacingPolicy:
    def clamp(v) -> int:
        try:
            n = int(float(v))
        except (TypeError, ValueError):
            return 0
        return n if n > 0 else 0

    mode = str(raw.get("mode", "off")).strip().lower()
    if mode not in MODES:
        mode = "off"
    return PacingPolicy(
        mode=mode,
        base_ms=clamp(raw.get("base_ms")),
        jitter_ms=clamp(raw.get("jitter_ms")),
        increment_ms=clamp(raw.get("increment_ms")),
        max_ms=clamp(raw.get("max_ms")),
    )


def next_delay_ms(policy: PacingPolicy, count: int, rng: _random.Random | None = None) -> int:
    if policy.mode == "fixed":
        return policy.base_ms
    if policy.mode == "jitter":
        r = (rng or _random).uniform(-policy.jitter_ms, policy.jitter_ms)
        return max(0, int(round(policy.base_ms + r)))
    if policy.mode == "increment":
        delay = policy.base_ms + max(0, count) * policy.increment_ms
        if policy.max_ms > 0:
            delay = min(delay, policy.max_ms)
        return delay
    return 0
