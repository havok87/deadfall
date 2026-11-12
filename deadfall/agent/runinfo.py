from __future__ import annotations

import time
from collections import Counter
from dataclasses import dataclass, field


@dataclass
class RunInfo:
    start_time: float = field(default_factory=time.monotonic)
    round_number: int = 0
    turn_count: int = 0
    input_tokens: int = 0
    output_tokens: int = 0
    cache_tokens: int = 0
    tools_called: Counter = field(default_factory=Counter)
    findings_recorded: int = 0
    assets_discovered: int = 0

    def tick(self) -> None:
        self.turn_count += 1

    def record_tokens(
        self,
        input_t: int,
        output_t: int,
        cache_read: int = 0,
        cache_write: int = 0,
    ) -> None:
        self.input_tokens += input_t
        self.output_tokens += output_t
        self.cache_tokens += cache_read + cache_write

    def record_tool(self, name: str) -> None:
        self.tools_called[name] += 1

    def summary(self) -> dict:
        elapsed = time.monotonic() - self.start_time
        return {
            "elapsed_seconds": round(elapsed, 2),
            "round_number": self.round_number,
            "turn_count": self.turn_count,
            "input_tokens": self.input_tokens,
            "output_tokens": self.output_tokens,
            "cache_tokens": self.cache_tokens,
            "tools_called": dict(self.tools_called),
            "findings_recorded": self.findings_recorded,
            "assets_discovered": self.assets_discovered,
        }
