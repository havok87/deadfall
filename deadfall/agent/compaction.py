from __future__ import annotations

import json
import logging
import re
from pathlib import Path
from typing import Any

log = logging.getLogger("deadfall.agent.compaction")

CHARS_PER_TOKEN_ESTIMATE = 4
OVERSIZED_TOOL_OUTPUT_CHARS = 16_384
_SAFE_ID_RE = re.compile(r"[^A-Za-z0-9_.-]+")


def spill_oversized_tool_output(
    text: str,
    work_dir: str | Path | None,
    tool_use_id: str,
    *,
    limit: int = OVERSIZED_TOOL_OUTPUT_CHARS,
) -> str:
    """Persist oversized tool output to workspace disk and return a compact head+tail preview."""
    if not text or len(text) <= limit or not work_dir:
        return text
    try:
        out_dir = Path(work_dir) / "tool_outputs"
        out_dir.mkdir(parents=True, exist_ok=True)
        safe_id = _SAFE_ID_RE.sub("_", str(tool_use_id or "output"))[:80] or "output"
        out_path = out_dir / f"{safe_id}.txt"
        out_path.write_text(text, encoding="utf-8", errors="replace")
        head = text[:4096]
        tail = text[-2048:]
        omitted = len(text) - len(head) - len(tail)
        return (
            f"{head}\n\n"
            f"[... {omitted} chars omitted; full {len(text)}-char output saved to {out_path} — "
            f"use read_file to inspect specific ranges ...]\n\n"
            f"{tail}"
        )
    except Exception:
        log.debug("failed spilling oversized tool output", exc_info=True)
        return text


def estimate_tokens(messages: list[dict[str, Any]]) -> int:
    total = 0
    for msg in messages:
        content = msg.get("content", "")
        if isinstance(content, str):
            total += len(content) // CHARS_PER_TOKEN_ESTIMATE
        elif isinstance(content, list):
            for block in content:
                if isinstance(block, dict):
                    for v in block.values():
                        if isinstance(v, str):
                            total += len(v) // CHARS_PER_TOKEN_ESTIMATE
                        elif isinstance(v, (dict, list)):
                            try:
                                total += len(json.dumps(v, default=str)) // CHARS_PER_TOKEN_ESTIMATE
                            except Exception:
                                total += len(str(v)) // CHARS_PER_TOKEN_ESTIMATE
    return total


def compact_messages(
    messages: list[dict[str, Any]],
    max_tokens: int,
    *,
    keep_recent: int = 6,
) -> list[dict[str, Any]]:
    if estimate_tokens(messages) <= max_tokens:
        return messages

    if len(messages) <= keep_recent + 1:
        return messages

    system_msgs = [m for m in messages if m.get("role") == "system"]
    # A tool response and every call in its assistant turn are one protocol unit.
    # Move the cut backwards until no retained result refers to a removed call.
    cut = len(messages) - keep_recent
    calls = {
        block.get("id"): i
        for i, message in enumerate(messages)
        if isinstance(message.get("content"), list)
        for block in message["content"]
        if isinstance(block, dict) and block.get("type") == "tool_use"
    }
    while True:
        earlier = [
            calls[block["tool_use_id"]]
            for message in messages[cut:]
            if isinstance(message.get("content"), list)
            for block in message["content"]
            if isinstance(block, dict)
            and block.get("type") == "tool_result"
            and block.get("tool_use_id") in calls
            and calls[block["tool_use_id"]] < cut
        ]
        if not earlier:
            break
        cut = min(earlier)
    if cut <= len(system_msgs):
        return messages
    recent = messages[cut:]
    old = messages[len(system_msgs) : cut]

    summary_parts: list[str] = []
    for msg in old:
        role = msg.get("role", "?")
        content = msg.get("content", "")
        if isinstance(content, list):
            texts = []
            for block in content:
                if isinstance(block, dict):
                    if block.get("type") == "text":
                        texts.append(block.get("text", ""))
                    elif block.get("type") == "tool_result":
                        raw = str(block.get("content") or "").strip()
                        first_line = raw.splitlines()[0][:140] if raw else ""
                        status = "err" if block.get("is_error") else "ok"
                        tid = block.get("tool_use_id", "")
                        texts.append(f"[tool_result:{tid} ({status})] {first_line}".strip())
            content = " ".join(texts)
        if not content:
            continue
        truncated = content[:300]
        summary_parts.append(f"[{role}] {truncated}")

    summary_text = "\n".join(summary_parts)
    if len(summary_text) > 2000:
        summary_text = summary_text[:2000] + "\n[...earlier context truncated]"

    summary_msg = {
        "role": "user",
        "content": f"[Context summary of {len(old)} earlier messages]\n{summary_text}",
    }

    result = system_msgs + [summary_msg] + recent
    log.info(
        "compacted %d messages to %d (estimated %d tokens)",
        len(messages),
        len(result),
        estimate_tokens(result),
    )
    return result
