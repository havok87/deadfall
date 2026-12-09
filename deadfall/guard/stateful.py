"""Stateful target guardrails, mutating curl/wget classification, anti-poll escalation, and task retarget (PARITY-006)."""

from __future__ import annotations

import hashlib
import re
import shlex
from collections import deque
from dataclasses import dataclass, field
from typing import Any

_MUTATING_METHODS = frozenset({"POST", "PUT", "PATCH", "DELETE"})
_CURL_DATA_FLAGS = (
    "-d",
    "--data",
    "--data-raw",
    "--data-binary",
    "--data-urlencode",
    "--data-ascii",
    "--json",
    "-F",
    "--form",
    "--form-string",
    "-T",
    "--upload-file",
)
_WGET_DATA_FLAGS = (
    "--post-data",
    "--post-file",
    "--body-data",
    "--body-file",
)
_SLEEP_LOOP_RE = re.compile(r"\b(?:while\s+true|while\s*:|for\s*\(\(\s*;\s*;\s*\)\)).*\bsleep\b", re.I | re.S)


def classify_http_shell_command(command: str) -> dict[str, Any]:
    """Classify curl/wget shell commands for mutating body/method flags (incl. attached values)."""
    text = str(command or "").strip()
    if not text:
        return {"tool": "", "mutating": False, "reasons": []}
    try:
        tokens = shlex.split(text)
    except ValueError:
        tokens = text.split()
    if not tokens:
        return {"tool": "", "mutating": False, "reasons": []}

    # Inspect each pipeline/chain segment so `env ... curl ...` or `foo && curl ...` is caught.
    reasons: list[str] = []
    detected_tool = ""
    i = 0
    while i < len(tokens):
        tok = tokens[i]
        base = tok.rsplit("/", 1)[-1].lower()
        if base in ("curl", "wget"):
            detected_tool = base
            j = i + 1
            while j < len(tokens) and tokens[j] not in ("&&", "||", ";", "|"):
                arg = tokens[j]
                if base == "curl":
                    if arg in ("-X", "--request") and j + 1 < len(tokens):
                        method = tokens[j + 1].upper()
                        if method in _MUTATING_METHODS:
                            reasons.append(f"curl {arg} {method}")
                        j += 2
                        continue
                    if arg.startswith("-X") and len(arg) > 2:
                        method = arg[2:].upper()
                        if method in _MUTATING_METHODS:
                            reasons.append(f"curl -X{method}")
                        j += 1
                        continue
                    if arg.startswith("--request="):
                        method = arg.split("=", 1)[1].upper()
                        if method in _MUTATING_METHODS:
                            reasons.append(f"curl --request={method}")
                        j += 1
                        continue
                    if any(
                        arg == flag
                        or arg.startswith(flag + "=")
                        or (flag in ("-d", "-F", "-T") and arg.startswith(flag) and len(arg) > len(flag))
                        for flag in _CURL_DATA_FLAGS
                    ):
                        reasons.append(f"curl body flag {arg.split('=', 1)[0]}")
                elif base == "wget":
                    if arg.startswith("--method="):
                        method = arg.split("=", 1)[1].upper()
                        if method in _MUTATING_METHODS:
                            reasons.append(f"wget --method={method}")
                    elif arg == "--method" and j + 1 < len(tokens):
                        method = tokens[j + 1].upper()
                        if method in _MUTATING_METHODS:
                            reasons.append(f"wget --method {method}")
                        j += 2
                        continue
                    elif any(arg == flag or arg.startswith(flag + "=") for flag in _WGET_DATA_FLAGS):
                        reasons.append(f"wget body flag {arg.split('=', 1)[0]}")
                j += 1
            i = j
            continue
        i += 1
    return {"tool": detected_tool, "mutating": bool(reasons), "reasons": reasons}


@dataclass
class AntiPollTracker:
    """Tracks repeated identical polling commands/requests and escalates when stuck."""

    warn_threshold: int = 4
    block_threshold: int = 7
    _recent: deque[str] = field(default_factory=lambda: deque(maxlen=16))

    def check_command(self, tool_name: str, command_or_key: str) -> tuple[str, str]:
        """Return (action, message) where action is 'allow' | 'warn' | 'block'."""
        text = str(command_or_key or "").strip()
        if _SLEEP_LOOP_RE.search(text):
            return ("block", "unbounded shell polling loop (while/sleep) blocked by stateful guardrail")
        if not text:
            return ("allow", "")
        sig = hashlib.sha256(f"{tool_name}:{text}".encode("utf-8", "replace")).hexdigest()[:16]
        self._recent.append(sig)
        streak = 0
        for item in reversed(self._recent):
            if item == sig:
                streak += 1
            else:
                break
        if streak >= self.block_threshold:
            return ("block", f"anti-poll escalation: {tool_name} polled the identical request {streak} times in a row")
        if streak >= self.warn_threshold:
            return ("warn", f"anti-poll warning: {tool_name} repeated identical request {streak} times")
        return ("allow", "")


def replace_whole_host(text: str, old_host: str, new_host: str) -> str:
    """Replace whole hostname occurrences without corrupting longer superstrings (#935)."""
    old_h = (old_host or "").strip()
    new_h = (new_host or "").strip()
    if not old_h or not new_h or old_h.lower() == new_h.lower():
        return text
    pattern = re.compile(r"(?<![A-Za-z0-9_.-])" + re.escape(old_h) + r"(?![A-Za-z0-9_.-])", re.IGNORECASE)
    return pattern.sub(new_h, text or "")


async def retarget_task(task_id: int, old_host: str, new_host: str, *, reason: str = "") -> dict[str, Any]:
    """Retarget a task's goal, description, and scope domain from old_host to new_host (#623/#653/#935)."""
    from deadfall.db.connection import pool
    from deadfall.db.lifecycle import lock_task

    old_h = (old_host or "").strip().lower()
    new_h = (new_host or "").strip().lower()
    if not old_h or not new_h:
        raise ValueError("old_host and new_host are required")
    if any(c.isspace() for c in old_h + new_h) or "/" in old_h or "/" in new_h:
        raise ValueError("hosts must be bare hostnames or IPs without paths or whitespace")
    if old_h == new_h:
        raise ValueError("new_host must differ from old_host")

    async with pool().acquire() as conn, conn.transaction():
        task = await lock_task(conn, task_id)
        new_goal = replace_whole_host(task["goal"] or "", old_h, new_h)
        new_desc = replace_whole_host(task["description"] or "", old_h, new_h)
        await conn.execute(
            "UPDATE tasks SET goal=$2, description=$3, updated_at=now() WHERE id=$1",
            task_id,
            new_goal,
            new_desc,
        )
        # Keep retargeted task scope in the domain column (#653), matching whole hosts only (#935).
        updated_scope = await conn.execute(
            "UPDATE task_scope SET domain=$3 WHERE task_id=$1 AND lower(domain)=$2",
            task_id,
            old_h,
            new_h,
        )
        if updated_scope == "UPDATE 0":
            await conn.execute(
                "INSERT INTO task_scope(task_id,kind,domain,source,reason) "
                "VALUES($1,'subdomain',$2,'manual',$3) ON CONFLICT DO NOTHING",
                task_id,
                new_h,
                reason or f"Retargeted from {old_h} to {new_h}",
            )
        await conn.execute(
            "INSERT INTO activity(exploration_id,worker,kind,summary,detail) "
            "VALUES($1,'operator','task_retarget',$2,$3)",
            task["exploration_id"],
            f"Retargeted task from {old_h} to {new_h}",
            reason or f"old_host={old_h} new_host={new_h}",
        )
    return {
        "task_id": task_id,
        "old_host": old_h,
        "new_host": new_h,
        "goal": new_goal,
        "description": new_desc,
    }
