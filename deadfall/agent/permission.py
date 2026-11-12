from __future__ import annotations

import fnmatch
import re
from dataclasses import dataclass, field
from enum import StrEnum
from typing import Any, Callable


class Behavior(StrEnum):
    ALLOW = "allow"
    DENY = "deny"
    ASK = "ask"


class Mode(StrEnum):
    DEFAULT = "default"
    ACCEPT_EDITS = "acceptEdits"
    BYPASS = "bypassPermissions"
    PLAN = "plan"
    DONT_ASK = "dontAsk"
    AUTO = "auto"


@dataclass
class Decision:
    behavior: Behavior
    updated_input: dict[str, Any] | None = None
    message: str = ""
    suggestions: list[str] = field(default_factory=list)


@dataclass
class PermissionContext:
    mode: Mode = Mode.DEFAULT
    working_dir: str = ""
    allowed: list[str] = field(default_factory=list)
    disallowed: list[str] = field(default_factory=list)


CanUseTool = Callable[[str, dict[str, Any], PermissionContext], Decision]

_EDIT_TOOLS = {"Write", "Edit", "NotebookEdit"}


def _match_rule(rules: list[str], tool_name: str) -> bool:
    for rule in rules:
        if rule == tool_name:
            return True
        m = re.match(r"^(.+)\((.+)\)$", rule)
        if m:
            base, pattern = m.group(1), m.group(2)
            if base == tool_name and fnmatch.fnmatch(tool_name, pattern):
                return True
            if fnmatch.fnmatch(tool_name, base):
                return True
        elif fnmatch.fnmatch(tool_name, rule):
            return True
    return False


def evaluate(
    tool_name: str,
    input: dict[str, Any],
    *,
    is_read_only: bool,
    tool_decision: CanUseTool | None,
    ctx: PermissionContext,
    ask: Callable[[str, dict[str, Any]], Decision],
) -> Decision:
    if _match_rule(ctx.disallowed, tool_name):
        return Decision(behavior=Behavior.DENY, message="tool is disallowed by rule")

    if tool_decision is not None:
        td = tool_decision(tool_name, input, ctx)
        if td.behavior == Behavior.DENY:
            return td

    if ctx.mode == Mode.BYPASS:
        return Decision(behavior=Behavior.ALLOW)

    if ctx.mode == Mode.PLAN and not is_read_only:
        return Decision(behavior=Behavior.DENY, message="non-read-only tool denied in plan mode")

    if _match_rule(ctx.allowed, tool_name):
        return Decision(behavior=Behavior.ALLOW)

    if ctx.mode == Mode.ACCEPT_EDITS and tool_name in _EDIT_TOOLS:
        return Decision(behavior=Behavior.ALLOW)

    if is_read_only:
        return Decision(behavior=Behavior.ALLOW)

    if tool_decision is not None:
        td = tool_decision(tool_name, input, ctx)
        if td.behavior == Behavior.ALLOW:
            return td

    if ctx.mode in (Mode.DONT_ASK, Mode.AUTO):
        return Decision(behavior=Behavior.DENY, message="interactive prompt suppressed")

    return ask(tool_name, input)
