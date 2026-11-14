from __future__ import annotations

import logging
from dataclasses import dataclass, field
from typing import Any

from deadfall.agent.tools import Tool, ToolRegistry
from deadfall.mcphttp.client import MCPServer

log = logging.getLogger("deadfall.agent.deferred")


@dataclass
class DeferredTool:
    name: str
    server_id: int
    _server: MCPServer
    _loaded: bool = field(default=False, init=False)
    _tool: Tool | None = field(default=None, init=False)

    async def load(self) -> Tool:
        if self._loaded and self._tool is not None:
            return self._tool

        discovered = await self._server.connect()
        for mcp_tool in discovered:
            if mcp_tool.name == self.name:
                srv = self._server
                tool_name = self.name

                def _make_exec(s: MCPServer, tn: str):
                    import json

                    async def _call(params: dict[str, Any]) -> str:
                        result = await s.call_tool(tn, params)
                        return json.dumps(result, default=str)

                    return _call

                self._tool = Tool(
                    name=tool_name,
                    description=mcp_tool.description,
                    input_schema=mcp_tool.input_schema,
                    execute=_make_exec(srv, tool_name),
                )
                self._loaded = True
                return self._tool

        raise KeyError(f"tool {self.name!r} not found on server {self.server_id}")


class DeferredRegistry:
    def __init__(self, inner: ToolRegistry) -> None:
        self._inner = inner
        self._deferred: dict[str, DeferredTool] = {}

    def register_deferred(self, deferred: DeferredTool) -> None:
        self._deferred[deferred.name] = deferred

    async def get(self, name: str) -> Tool | None:
        tool = self._inner.get(name)
        if tool is not None:
            return tool

        dt = self._deferred.get(name)
        if dt is None:
            return None

        loaded = await dt.load()
        self._inner.register(loaded)
        return loaded

    def schemas(self) -> list[dict[str, Any]]:
        base = self._inner.schemas()
        for name, dt in self._deferred.items():
            if self._inner.get(name) is None:
                base.append(
                    {
                        "name": name,
                        "description": f"[deferred] {name}",
                        "input_schema": {"type": "object", "properties": {}},
                    }
                )
        return base

    def all_names(self) -> list[str]:
        names = [t.name for t in self._inner.all()]
        for name in self._deferred:
            if name not in names:
                names.append(name)
        return names


class DeferredTools:
    """Withhold schemas and enforce skill unlocks before dispatch."""

    def __init__(self, registry: ToolRegistry):
        self.registry = registry
        self.tools: dict[str, Tool] = {}
        self.global_names: set[str] = set()
        self._sessions: dict[tuple, set[str]] = {}
        self.skills: dict[str, list[str]] = {}

    def _session_key(self):
        from deadfall.agent.run_context import current

        ctx = current.get()
        return (ctx.task_id, ctx.conversation_id, ctx.intent_id, ctx.session_id) if ctx else (None,)

    @property
    def unlocked(self):
        return self._sessions.setdefault(self._session_key(), set(self.global_names))

    def reset_session(self):
        self._sessions.pop(self._session_key(), None)

    def add(self, tool: Tool, *, unlocked: bool):
        self.tools[tool.name] = tool
        self.registry._tools.pop(tool.name, None)
        if unlocked:
            self.global_names.add(tool.name)
            for names in self._sessions.values():
                names.add(tool.name)

    def unlock_skill(self, name: str) -> list[str]:
        names = self.skills.get(name, [])
        self.unlocked.update(names)
        return names

    def resolve(self, name: str) -> Tool:
        if name not in self.unlocked:
            raise ValueError(f"tool {name!r} is not available; invoke its visible skill first")
        if name not in self.tools:
            raise ValueError(f"unknown extra tool {name!r}")
        return self.tools[name]

    def install(self):
        import json

        async def search(params):
            query = str(params.get("query", "")).lower()
            matches = [
                {"name": name, "description": tool.description, "input_schema": tool.input_schema}
                for name, tool in self.tools.items()
                if name in self.unlocked
                and (not query or any(word in (name + " " + tool.description).lower() for word in query.split()))
            ]
            return json.dumps(matches[: max(1, min(int(params.get("limit", 10)), 50))])

        async def execute(params):
            tool = self.resolve(params.get("name") or params.get("tool"))
            arguments = params.get("arguments", params.get("input", {}))
            if isinstance(arguments, str):
                arguments = json.loads(arguments)
            if not isinstance(arguments, dict):
                raise ValueError("extra tool arguments must be an object")
            return await tool.execute(arguments)

        self.registry.register(
            Tool(
                "SearchExtraTools",
                "Search available deferred tools and retrieve their full schemas.",
                {"type": "object", "properties": {"query": {"type": "string"}, "limit": {"type": "integer"}}},
                search,
            )
        )
        self.registry.register(
            Tool(
                "ExecuteExtraTool",
                "Execute an unlocked extra tool with arguments matching its retrieved schema.",
                {
                    "type": "object",
                    "properties": {"name": {"type": "string"}, "arguments": {"type": "object"}},
                    "required": ["name", "arguments"],
                },
                execute,
            )
        )
