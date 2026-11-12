from __future__ import annotations

import re
from dataclasses import dataclass
from datetime import datetime, timezone
from enum import StrEnum
from pathlib import Path
from typing import Any

from deadfall.agent.tools import Tool

STOPWORDS = frozenset("the a an and or of to in is it for on do i you my me what how can with this that".split())

STALENESS_HOURS = 48


class MemoryType(StrEnum):
    USER = "user"
    FEEDBACK = "feedback"
    PROJECT = "project"
    REFERENCE = "reference"


@dataclass
class Memory:
    name: str
    description: str = ""
    type: MemoryType = MemoryType.USER
    content: str = ""
    path: Path | None = None
    mod_time: datetime | None = None


class MemoryStore:
    def __init__(self, directory: str | Path) -> None:
        self._dir = Path(directory)
        self._dir.mkdir(parents=True, exist_ok=True)

    def scan(self) -> list[Memory]:
        memories: list[Memory] = []
        for p in self._dir.glob("*.md"):
            if p.name == "MEMORY.md":
                continue
            text = p.read_text(errors="replace")
            meta, body = _parse_frontmatter(text)
            mem = Memory(
                name=meta.get("name", p.stem),
                description=meta.get("description", ""),
                type=MemoryType(meta.get("type", "user")),
                content=body.strip(),
                path=p,
                mod_time=datetime.fromtimestamp(p.stat().st_mtime, tz=timezone.utc),
            )
            memories.append(mem)
        memories.sort(key=lambda m: m.mod_time or datetime.min.replace(tzinfo=timezone.utc), reverse=True)
        return memories

    def read(self, name: str) -> Memory | None:
        slug = _slug(name)
        p = self._dir / f"{slug}.md"
        if not p.exists():
            return None
        text = p.read_text(errors="replace")
        meta, body = _parse_frontmatter(text)
        return Memory(
            name=meta.get("name", p.stem),
            description=meta.get("description", ""),
            type=MemoryType(meta.get("type", "user")),
            content=body.strip(),
            path=p,
            mod_time=datetime.fromtimestamp(p.stat().st_mtime, tz=timezone.utc),
        )

    def save(self, memory: Memory) -> None:
        slug = _slug(memory.name)
        p = self._dir / f"{slug}.md"
        p.write_text(_render_frontmatter(memory))
        memory.path = p
        memory.mod_time = datetime.fromtimestamp(p.stat().st_mtime, tz=timezone.utc)
        self._rebuild_index()

    def index(self) -> str:
        p = self._dir / "MEMORY.md"
        if not p.exists():
            return ""
        return p.read_text(errors="replace")

    def relevant(self, query: str, max_results: int = 5) -> list[Memory]:
        tokens = _tokenize(query)
        if not tokens:
            return self.scan()[:max_results]
        scored: list[tuple[int, Memory]] = []
        for mem in self.scan():
            score = 0
            name_lower = mem.name.lower()
            type_lower = mem.type.value.lower()
            desc_lower = mem.description.lower()
            content_lower = mem.content.lower()
            for tok in tokens:
                if tok in name_lower or tok in type_lower:
                    score += 3
                if tok in desc_lower:
                    score += 2
                if tok in content_lower:
                    score += 1
            if score > 0:
                scored.append((score, mem))
        scored.sort(
            key=lambda pair: (
                pair[0],
                (pair[1].mod_time or datetime.min.replace(tzinfo=timezone.utc)).timestamp(),
            ),
            reverse=True,
        )
        return [mem for _, mem in scored[:max_results]]

    def system_segment(self) -> str:
        memories = self.scan()
        if not memories:
            return ""
        return render_for_injection(memories)

    def _rebuild_index(self) -> None:
        memories = self.scan()
        lines = ["# Memory Index", ""]
        for mem in memories:
            slug = _slug(mem.name)
            lines.append(f"- [{mem.name}]({slug}.md) ({mem.type.value}): {mem.description}")
        lines.append("")
        (self._dir / "MEMORY.md").write_text("\n".join(lines))


def render_for_injection(memories: list[Memory]) -> str:
    now = datetime.now(tz=timezone.utc)
    parts: list[str] = []
    for mem in memories:
        header = f"## {mem.name} ({mem.type.value})"
        if mem.description:
            header += f"\n{mem.description}"
        if mem.mod_time and (now - mem.mod_time).total_seconds() > STALENESS_HOURS * 3600:
            age_days = int((now - mem.mod_time).total_seconds() / 86400)
            header += f"\n[stale: last updated {age_days} days ago]"
        parts.append(f"{header}\n\n{mem.content}")
    return "\n\n---\n\n".join(parts)


def _tokenize(text: str) -> list[str]:
    words = re.findall(r"[a-z0-9]+", text.lower())
    return [w for w in words if len(w) >= 2 and w not in STOPWORDS]


def _slug(name: str) -> str:
    return re.sub(r"[^a-z0-9]+", "-", name.lower()).strip("-")


def _parse_frontmatter(text: str) -> tuple[dict[str, str], str]:
    if not text.startswith("---"):
        return {}, text
    end = text.find("---", 3)
    if end == -1:
        return {}, text
    fm_block = text[3:end].strip()
    body = text[end + 3 :].lstrip("\n")
    meta: dict[str, str] = {}
    for line in fm_block.splitlines():
        if ":" in line:
            key, _, val = line.partition(":")
            meta[key.strip()] = val.strip()
    return meta, body


def _render_frontmatter(memory: Memory) -> str:
    lines = [
        "---",
        f"name: {memory.name}",
        f"type: {memory.type.value}",
        f"description: {memory.description}",
        "---",
        "",
        memory.content,
        "",
    ]
    return "\n".join(lines)


def recall_tool(store: MemoryStore) -> Tool:
    async def execute(params: dict[str, Any]) -> str:
        query = params.get("query", "")
        max_results = params.get("max_results", 5)
        memories = store.relevant(query, max_results=max_results)
        if not memories:
            return "No memories found."
        return render_for_injection(memories)

    return Tool(
        name="RecallMemory",
        description="Search long-term memory for relevant information by keyword query.",
        input_schema={
            "type": "object",
            "properties": {
                "query": {"type": "string", "description": "Search query for memory recall"},
                "max_results": {"type": "integer", "description": "Max memories to return", "default": 5},
            },
            "required": ["query"],
        },
        execute=execute,
    )


def record_tool(store: MemoryStore) -> Tool:
    async def execute(params: dict[str, Any]) -> str:
        name = params["name"]
        content = params["content"]
        mem_type = MemoryType(params.get("type", "user"))
        description = params.get("description", "")
        mem = Memory(name=name, description=description, type=mem_type, content=content)
        store.save(mem)
        return f"Memory '{name}' saved."

    return Tool(
        name="RecordMemory",
        description="Save information to long-term memory for future recall.",
        input_schema={
            "type": "object",
            "properties": {
                "name": {"type": "string", "description": "Short name for the memory"},
                "content": {"type": "string", "description": "Content to remember"},
                "type": {
                    "type": "string",
                    "enum": ["user", "feedback", "project", "reference"],
                    "default": "user",
                },
                "description": {"type": "string", "description": "Brief description"},
            },
            "required": ["name", "content"],
        },
        execute=execute,
    )


def memory_tools(store: MemoryStore) -> list[Tool]:
    return [recall_tool(store), record_tool(store)]
