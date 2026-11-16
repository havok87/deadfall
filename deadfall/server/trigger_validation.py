"""Shared validation for trigger creation and partial updates."""
import json

FLAGS = ("on_finding", "on_goal_met", "on_task_timeout", "on_tool_call", "on_task_create")
MESSAGES = ("interval_message", "finding_message", "goal_message", "task_timeout_message", "tool_call_message", "task_create_message")

def tool_names(value):
    if isinstance(value, str):
        try:
            value = json.loads(value) if value.strip().startswith("[") else value.split(",")
        except ValueError as exc:
            raise ValueError("tool_names must contain valid JSON or comma-separated names") from exc
    if not isinstance(value, list) or any(not isinstance(n, str) for n in value):
        raise ValueError("tool_names must be an array or comma-separated names")
    return list(dict.fromkeys(n.strip().casefold() for n in value if n.strip()))


def validate(data, existing=None):
    allowed = {"enabled", "interval_sec", "tool_names", *FLAGS, *MESSAGES}
    values = {k: v for k, v in data.items() if k in allowed}
    merged = {**(existing or {}), **values}
    for key in ("enabled", *FLAGS):
        if key in merged and type(merged[key]) is not bool:
            raise ValueError(f"{key} must be boolean")
    interval = merged.get("interval_sec", 0)
    if type(interval) is not int or interval < 0 or interval > 2147483647:
        raise ValueError("interval_sec must be a nonnegative integer")
    names = tool_names(merged.get("tool_names", ""))
    if len(names) > 200 or any(len(n) > 200 for n in names):
        raise ValueError("too many or oversized tool names")
    if "tool_names" in values:
        values["tool_names"] = json.dumps(names) if names else ""
    if not interval and not any(merged.get(flag) for flag in FLAGS):
        raise ValueError("select at least one trigger condition")
    if merged.get("on_tool_call") and not names:
        raise ValueError("tool-call trigger requires at least one tool")
    for key in MESSAGES:
        if key in values and (not isinstance(values[key], str) or len(values[key].encode()) > 16000):
            raise ValueError(f"{key} must be text of at most 16000 bytes")
    return values
