"""Repeated tool-failure loop detector for worker sessions (PARITY-005)."""

from __future__ import annotations

import hashlib
import json
import re
from collections import deque
from dataclasses import dataclass, field
from typing import Any

_ERROR_MARKER_RE = re.compile(
    r"(?i)(?:^error:|traceback \(most recent call last\)|command not found|permission denied|"
    r"exit code [1-9]\d*|connection refused|name or service not known|no such file or directory|"
    r"\[deadfall platform control|timed out after)"
)
_DIGIT_NOISE_RE = re.compile(r"\b\d+(?:\.\d+)?(?:ms|s)?\b")


def is_tool_failure(result_text: str, is_error: bool) -> bool:
    if is_error:
        return True
    text = str(result_text or "")
    if not text:
        return False
    if _ERROR_MARKER_RE.search(text[:1000]):
        return True
    try:
        parsed = json.loads(text)
        if isinstance(parsed, dict) and (parsed.get("error") or parsed.get("status") == "error"):
            return True
    except ValueError:
        pass
    return False


def _canonical_input(tool_input: Any) -> str:
    try:
        raw = json.dumps(tool_input, sort_keys=True, default=str)
    except Exception:
        raw = str(tool_input)
    return hashlib.sha256(raw.encode("utf-8", "replace")).hexdigest()[:16]


def _canonical_error(result_text: str) -> str:
    first_lines = "\n".join(str(result_text or "").splitlines()[:4]).strip().lower()
    normalized = _DIGIT_NOISE_RE.sub("<n>", first_lines)
    normalized = " ".join(normalized.split())[:240]
    return hashlib.sha256(normalized.encode("utf-8", "replace")).hexdigest()[:16]


@dataclass
class FailLoopDetector:
    """Detects when an agent gets stuck repeating failing or identical no-op tool calls."""

    threshold: int = 4
    noop_threshold: int = 5
    window: int = 8
    _history: deque[tuple[str, str, str]] = field(default_factory=deque, init=False)
    _consecutive_same_call: int = field(default=0, init=False)
    _consecutive_same_error: int = field(default=0, init=False)
    _consecutive_same_noop: int = field(default=0, init=False)
    _last_call_key: tuple[str, str] | None = field(default=None, init=False)
    _last_error_key: tuple[str, str] | None = field(default=None, init=False)
    _last_noop_key: tuple[str, str, str] | None = field(default=None, init=False)

    def reset(self) -> None:
        self._history.clear()
        self._consecutive_same_call = 0
        self._consecutive_same_error = 0
        self._consecutive_same_noop = 0
        self._last_call_key = None
        self._last_error_key = None
        self._last_noop_key = None

    def record(self, tool_name: str, tool_input: Any, result_text: str, is_error: bool) -> str | None:
        """Record a tool execution outcome. Returns a pause reason if a fail-loop or spin-loop is detected."""
        input_sig = _canonical_input(tool_input)
        output_sig = _canonical_error(result_text)

        if not is_tool_failure(result_text, is_error):
            self._consecutive_same_call = 0
            self._consecutive_same_error = 0
            self._last_call_key = None
            self._last_error_key = None
            noop_key = (tool_name, input_sig, output_sig)
            if noop_key == self._last_noop_key:
                self._consecutive_same_noop += 1
            else:
                self._last_noop_key = noop_key
                self._consecutive_same_noop = 1
            if self._consecutive_same_noop >= self.noop_threshold:
                return (
                    f"repeated identical tool loop: {tool_name} returned identical output "
                    f"{self._consecutive_same_noop} consecutive times with identical input"
                )
            return None

        self._consecutive_same_noop = 0
        self._last_noop_key = None
        call_key = (tool_name, input_sig)
        err_key = (tool_name, output_sig)

        if call_key == self._last_call_key:
            self._consecutive_same_call += 1
        else:
            self._last_call_key = call_key
            self._consecutive_same_call = 1

        if err_key == self._last_error_key:
            self._consecutive_same_error += 1
        else:
            self._last_error_key = err_key
            self._consecutive_same_error = 1

        self._history.append((tool_name, call_key[1], err_key[1]))
        while len(self._history) > max(self.window, self.threshold):
            self._history.popleft()

        if self._consecutive_same_call >= self.threshold:
            return f"repeated tool failure loop: {tool_name} failed {self._consecutive_same_call} consecutive times with identical input"
        if self._consecutive_same_error >= self.threshold:
            return f"repeated tool failure loop: {tool_name} failed {self._consecutive_same_error} consecutive times with the same error"

        # Also catch alternating 2-step failure loops within the sliding window.
        same_err_in_window = sum(1 for item in self._history if (item[0], item[2]) == err_key)
        if same_err_in_window >= self.threshold + 1:
            return f"repeated tool failure loop: {tool_name} produced the same error {same_err_in_window} times in the last {len(self._history)} calls"
        return None
