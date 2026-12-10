"""Pure command & callback parser and formatters for Inbound Chat Bridge (PARITY-032)."""

from __future__ import annotations

from typing import Any

READ_ONLY_COMMANDS = frozenset({"start", "help", "tasks", "status", "approvals"})


def parse_bridge_command(text: str) -> tuple[str, str]:
    """Parse an inbound Telegram message into (command, argument)."""
    raw = str(text or "").strip()
    if not raw:
        return "help", ""
    if not raw.startswith("/"):
        return "chat", raw
    parts = raw.split(None, 1)
    head = parts[0][1:]
    # Strip @BotUsername suffix in group chats (e.g. /tasks@DeadfallBot)
    if "@" in head:
        head = head.split("@", 1)[0]
    cmd = head.strip().lower()
    arg = parts[1].strip() if len(parts) > 1 else ""
    if cmd in ("start", "help", "tasks", "status", "pause", "resume", "approvals", "approve", "deny", "chat"):
        return cmd, arg
    return "unknown", raw


def parse_approval_callback(data: str) -> tuple[str, int] | None:
    """Parse Telegram inline callback data 'approval:allow:<id>' or 'approval:deny:<id>'."""
    raw = str(data or "").strip()
    parts = raw.split(":")
    if len(parts) != 3 or parts[0] != "approval":
        return None
    action, ident_raw = parts[1].strip().lower(), parts[2].strip()
    if action not in ("allow", "deny") or not ident_raw.isdecimal():
        return None
    ident = int(ident_raw)
    if ident <= 0:
        return None
    return ("allowed" if action == "allow" else "denied"), ident


def format_help() -> str:
    return (
        "DEADFALL Chat Bridge commands:\n"
        "/tasks - List recent tasks\n"
        "/status <task_id> - Show task status & findings\n"
        "/pause <task_id> - Pause a running task\n"
        "/resume <task_id> - Resume a paused task\n"
        "/approvals - List pending intercept approvals\n"
        "/approve <id> - Approve a pending intercept request\n"
        "/deny <id> - Deny a pending intercept request\n"
        "/chat <message> - Send a message to mainagent (or just send plain text)"
    )


def format_tasks_list(tasks: list[dict[str, Any]]) -> str:
    if not tasks:
        return "No active tasks found."
    lines = ["Tasks:"]
    for t in tasks[:15]:
        name = t.get("name") or t.get("description") or f"Task #{t.get('id')}"
        lines.append(f"#{t.get('id')} [{t.get('status', 'unknown')}] {str(name)[:80]}")
    return "\n".join(lines)


def format_task_status(task: dict[str, Any], findings_count: int = 0) -> str:
    name = task.get("name") or task.get("description") or f"Task #{task.get('id')}"
    return (
        f"Task #{task.get('id')}: {str(name)[:120]}\n"
        f"Status: {task.get('status', 'unknown')} (paused={bool(task.get('paused'))})\n"
        f"Findings: {findings_count}\n"
        f"Goal: {str(task.get('goal') or '')[:300]}"
    )


def format_approvals_list(pending: list[dict[str, Any]]) -> str:
    if not pending:
        return "No pending approvals."
    lines = ["Pending approvals:"]
    for p in pending[:10]:
        lines.append(
            f"#{p.get('id')} [{p.get('tool_name', '')}] task={p.get('task_id') or '-'} reason={str(p.get('reason') or '')[:100]}"
        )
    lines.append("Reply with /approve <id> or /deny <id>.")
    return "\n".join(lines)
