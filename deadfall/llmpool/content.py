"""Reassemble native content blocks without flattening signed provider state."""
from __future__ import annotations

import copy
import json


class TurnContent:
    def __init__(self):
        self.blocks = {}
        self.current_tool = None

    def add(self, chunk):
        index = getattr(chunk, "content_index", None)
        if block := getattr(chunk, "content_block", None):
            self.blocks[("content", index)] = copy.deepcopy(block)
        if chunk.delta_text:
            key = ("content", index) if index is not None else ("text", 0)
            block = self.blocks.setdefault(key, {"type": "text", "text": ""})
            block["text"] += chunk.delta_text
        if chunk.thinking or getattr(chunk, "thinking_signature", ""):
            key = ("content", index) if index is not None else ("thinking", 0)
            native = (getattr(chunk, "thinking_format", "") == "anthropic"
                      or getattr(chunk, "thinking_signature", "")
                      or self.blocks.get(key, {}).get("type") == "thinking")
            field = "thinking" if native else "text"
            block = self.blocks.setdefault(key, {"type": "thinking" if native else "reasoning", field: ""})
            if native and block["type"] == "reasoning":
                block["type"] = "thinking"
                block["thinking"] = block.pop("text")
            block[field] += chunk.thinking
            if signature := getattr(chunk, "thinking_signature", ""):
                block["signature"] = block.get("signature", "") + signature
        if chunk.tool_name:
            key = ("content", index) if index is not None else ("tool", chunk.tool_index if chunk.tool_index is not None else chunk.tool_use_id)
            self.current_tool = key
            self.blocks[key] = {"type": "tool_use", "id": chunk.tool_use_id or "",
                                "name": chunk.tool_name, "_json": chunk.tool_input_json}
        elif chunk.tool_input_json:
            key = ("content", index) if index is not None else (
                ("tool", chunk.tool_index) if chunk.tool_index is not None else self.current_tool)
            if key in self.blocks:
                self.blocks[key]["_json"] += chunk.tool_input_json

    @property
    def content(self):
        blocks = copy.deepcopy(list(self.blocks.values()))
        for block in blocks:
            if block["type"] == "tool_use":
                try:
                    block["input"] = json.loads(block.pop("_json") or "{}")
                except ValueError:
                    block["input"] = None
        return blocks

    @property
    def text(self):
        return "".join(b["text"] for b in self.content if b["type"] == "text")

    @property
    def calls(self):
        calls = []
        for raw, block in zip(self.blocks.values(), self.content):
            if block["type"] == "tool_use":
                call = {"id": block["id"], "name": block["name"], "input": block["input"]}
                if not isinstance(block["input"], dict):
                    call["invalid_input"] = raw["_json"]
                calls.append(call)
        return calls

    def message(self):
        content = self.content
        # Execute using the original parsed value, but persist a wire-valid
        # placeholder paired with the recoverable error result. The error keeps
        # the original argument text; no invalid call is executed as {}.
        for block in content:
            if block["type"] == "tool_use" and not isinstance(block["input"], dict):
                block["input"] = {}
        return {"role": "assistant", "content": self.text if all(b["type"] == "text" for b in content) else content}
