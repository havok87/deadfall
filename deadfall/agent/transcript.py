"""Validate persisted history before allowing a resumed agent to execute."""
from __future__ import annotations

import json


class TranscriptError(ValueError):
    pass


def _handled_argument_error(messages, index, call_id):
    """Only the immediately following result can explain legacy invalid input."""
    if index + 1 >= len(messages):
        return False
    following = messages[index + 1]
    if not isinstance(following, dict) or following.get("role") != "user":
        return False
    content = following.get("content")
    return isinstance(content, list) and any(
        isinstance(block, dict) and block.get("type") == "tool_result"
        and block.get("tool_use_id") == call_id and block.get("is_error") is True
        and isinstance(block.get("content"), str)
        and block["content"].startswith("error: tool arguments must be a valid JSON object")
        for block in content)


def validate_messages(messages):
    if not isinstance(messages, list):
        raise TranscriptError("Cannot resume: transcript must contain a list of messages")
    for index, message in enumerate(messages):
        if not isinstance(message, dict) or message.get("role") not in ("user", "assistant", "system"):
            raise TranscriptError("Cannot resume: transcript contains an invalid message")
        content = message.get("content")
        if isinstance(content, str):
            continue
        if not isinstance(content, list) or any(
            not isinstance(block, dict) or not isinstance(block.get("type"), str)
            for block in content
        ):
            raise TranscriptError("Cannot resume: transcript contains invalid message content")
        for block_index, block in enumerate(content):
            kind = block["type"]
            required = {"text": ("text",), "reasoning": ("text",), "thinking": ("thinking",),
                        "redacted_thinking": ("data",), "tool_use": ("id", "name"),
                        "tool_result": ("tool_use_id",)}.get(kind, ())
            if any(not isinstance(block.get(key), str) for key in required):
                raise TranscriptError("Cannot resume: transcript contains a damaged content block")
            if kind == "tool_use" and not isinstance(block.get("input"), dict):
                if not _handled_argument_error(messages, index, block.get("id")):
                    raise TranscriptError("Cannot resume: transcript contains damaged tool arguments")
                # Older versions persisted invalid input despite returning a
                # recoverable error. Repair only the replay copy, retaining the
                # original transcript and its matching error as audit evidence.
                messages = list(messages)
                content = [dict(value) for value in content]
                content[block_index]["input"] = {}
                message = {**message, "content": content}
                messages[index] = message
            if "signature" in block and not isinstance(block["signature"], str):
                raise TranscriptError("Cannot resume: transcript contains a damaged thinking signature")
    return messages


def load_transcript(raw):
    try:
        messages = json.loads(raw)
    except (ValueError, TypeError) as exc:
        raise TranscriptError("Cannot resume: persisted transcript is damaged; repair it or start a new session") from exc
    return validate_messages(messages)


def load_message(raw):
    return load_messages([raw])[0]


def load_messages(raw_messages):
    try:
        messages = [json.loads(raw) for raw in raw_messages]
    except (ValueError, TypeError) as exc:
        raise TranscriptError("Cannot resume: persisted conversation history is damaged") from exc
    return validate_messages(messages)
