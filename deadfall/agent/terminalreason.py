from __future__ import annotations

from enum import StrEnum

from deadfall.agent.taskclock import TaskClock


class TerminalReason(StrEnum):
    GOAL_MET = "goal_met"
    TIMEOUT = "timeout"
    MAX_TURNS = "max_turns"
    CANCELLED = "cancelled"
    ERROR = "error"
    WRAPUP_COMPLETE = "wrapup_complete"
    NO_WORK = "no_work"
    BUDGET = "budget"


def classify(
    *,
    goals_met: bool,
    clock: TaskClock,
    cancelled: bool,
    error: Exception | None,
    no_pending: bool,
) -> TerminalReason:
    if error is not None:
        return TerminalReason.ERROR
    if cancelled:
        return TerminalReason.CANCELLED
    if goals_met:
        return TerminalReason.GOAL_MET
    if clock.is_expired():
        if clock.max_turns > 0 and clock._turn_count >= clock.max_turns:
            return TerminalReason.MAX_TURNS
        return TerminalReason.TIMEOUT
    if clock._wrapup_started:
        return TerminalReason.WRAPUP_COMPLETE
    if no_pending:
        return TerminalReason.NO_WORK
    return TerminalReason.TIMEOUT
