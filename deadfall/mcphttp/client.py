from __future__ import annotations

import asyncio
import os
from contextlib import AsyncExitStack
from dataclasses import dataclass, field
from datetime import timedelta
from typing import Any

import httpx


@dataclass
class MCPTool:
    name: str
    description: str = ""
    input_schema: dict[str, Any] = field(default_factory=dict)


@dataclass
class MCPServer:
    id: int
    name: str
    transport: str
    command: str | None = None
    args: list[str] = field(default_factory=list)
    env: dict[str, str] = field(default_factory=dict)
    url: str | None = None
    insecure: bool = False
    timeout_seconds: int = 120
    _tools: list[MCPTool] = field(default_factory=list, repr=False)
    _runner: asyncio.Task | None = field(default=None, init=False, repr=False)
    _session: Any = field(default=None, init=False, repr=False)
    _closed: asyncio.Event | None = field(default=None, init=False, repr=False)

    @property
    def tools(self):
        return list(self._tools)

    async def connect(self):
        if self._session is not None:
            return self.tools
        ready = asyncio.get_running_loop().create_future()
        self._closed = asyncio.Event()
        self._runner = asyncio.create_task(self._serve(ready), name=f"mcp-{self.id}")
        try:
            await asyncio.wait_for(asyncio.shield(ready), self.timeout_seconds)
        except BaseException:
            await self.disconnect()
            raise
        return self.tools

    async def _serve(self, ready):
        from mcp import ClientSession, StdioServerParameters
        from mcp.client.stdio import stdio_client
        from mcp.client.sse import sse_client
        from mcp.client.streamable_http import streamablehttp_client

        def client_factory(headers=None, timeout=None, auth=None):
            return httpx.AsyncClient(
                headers={**self.env, **(headers or {})},
                timeout=timeout or self.timeout_seconds,
                auth=auth,
                verify=not self.insecure,
                follow_redirects=True,
            )

        try:
            async with AsyncExitStack() as stack:
                if self.transport == "stdio":
                    if not self.command:
                        raise ValueError("stdio transport requires a command")
                    streams = await stack.enter_async_context(
                        stdio_client(
                            StdioServerParameters(command=self.command, args=self.args, env={**os.environ, **self.env})
                        )
                    )
                elif self.transport in ("http", "sse"):
                    if not self.url:
                        raise ValueError("HTTP/SSE transport requires a URL")
                    transport = sse_client if self.transport == "sse" else streamablehttp_client
                    streams = await stack.enter_async_context(
                        transport(self.url, httpx_client_factory=client_factory, timeout=self.timeout_seconds)
                    )
                else:
                    raise ValueError("unsupported MCP transport")
                self._session = await stack.enter_async_context(
                    ClientSession(streams[0], streams[1], read_timeout_seconds=timedelta(seconds=self.timeout_seconds))
                )
                await self._session.initialize()
                self._tools = []
                cursor = None
                while True:
                    result = await self._session.list_tools(cursor=cursor)
                    self._tools.extend(MCPTool(t.name, t.description or "", t.inputSchema) for t in result.tools)
                    cursor = result.nextCursor
                    if not cursor:
                        break
                if not ready.done():
                    ready.set_result(None)
                await self._closed.wait()
        except BaseException as exc:
            if not ready.done():
                ready.set_exception(exc)
        finally:
            self._session = None

    async def call_tool(self, name, arguments):
        if self._session is None:
            raise RuntimeError("MCP server is not connected")
        result = await self._session.call_tool(name, arguments)
        contents = [b.model_dump(mode="json", exclude_none=True) for b in result.content]
        if result.isError:
            raise RuntimeError("\n".join(b.get("text", str(b)) for b in contents))
        return contents

    async def disconnect(self):
        if self._closed:
            self._closed.set()
        if self._runner:
            try:
                await asyncio.wait_for(asyncio.shield(self._runner), 10)
            except asyncio.TimeoutError:
                self._runner.cancel()
                await asyncio.gather(self._runner, return_exceptions=True)
            self._runner = None
        self._session = None
