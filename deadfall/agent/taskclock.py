from __future__ import annotations

import time
from dataclasses import dataclass, field


@dataclass
class TaskClock:
    timeout_seconds: int = 0
    max_turns: int = 50
    wrapup_prompt: str = ""
    wrapup_max_turns: int = 10
    deadline_unix: float = 0.0
    wrapup_max_seconds: int = 180
    _start_time: float = field(default=0.0, init=False)
    _turn_count: int = field(default=0, init=False)
    _wrapup_started: bool = field(default=False, init=False)

    def start(self) -> None:
        self._start_time = time.monotonic()

    def tick(self) -> int:
        self._turn_count += 1
        return self._turn_count

    def remaining_seconds(self) -> float:
        if self.deadline_unix:
            return max(0.0, self.deadline_unix - time.time())
        if self.timeout_seconds <= 0:
            return float("inf")
        elapsed = time.monotonic() - self._start_time
        return max(0.0, self.timeout_seconds - elapsed)

    def should_wrapup(self) -> bool:
        if self.timeout_seconds > 0:
            window = self.timeout_seconds * 0.15
            if self.wrapup_max_seconds > 0:
                window = min(window, float(self.wrapup_max_seconds))
            if self.remaining_seconds() <= window:
                return True
        if self.max_turns > 0 and self._turn_count >= max(1, int(self.max_turns * 0.8)):
            return True
        return False

    def is_expired(self) -> bool:
        if (self.deadline_unix or self.timeout_seconds > 0) and self.remaining_seconds() <= 0:
            return True
        if self.max_turns > 0 and self._turn_count >= self.max_turns:
            return True
        return False

    def wrapup_message(self) -> str:
        if self.wrapup_prompt:
            return self.wrapup_prompt
        return "You are running low on time. Summarize your findings, record any remaining observations, and wrap up."
