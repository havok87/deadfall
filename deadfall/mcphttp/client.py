from __future__ import annotations

import asyncio
import logging
import os
from contextlib import AsyncExitStack
from dataclasses import dataclass, field
from datetime import timedelta
from typing import Any

import httpx

log = logging.getLogger("deadfall.mcphttp")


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

    def __post_init__(self):
        self.timeout_seconds = self.timeout_seconds if self.timeout_seconds > 0 else 120
        if self.transport in ("http", "sse"):
            normalized = {}
            for name, value in self.env.items():
                name = name.strip()
                if not name or any(c in name for c in "\r\n") or any(c in str(value) for c in "\r\n"):
                    raise ValueError("MCP HTTP headers require a nonblank name and cannot contain CR/LF")
                normalized[name] = str(value)
            self.env = normalized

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

        async def read_error(response):
            if response.status_code >= 400:
                await response.aread()

        def client_factory(headers=None, timeout=None, auth=None):
            return httpx.AsyncClient(
                headers={**self.env, **(headers or {})},
                timeout=timeout or self.timeout_seconds,
                auth=auth,
                verify=not self.insecure,
                follow_redirects=True,
                trust_env=False,
                event_hooks={"response": [read_error]},
            )

        class CompatibleSession(ClientSession):
            offered_version = None

            async def send_request(session, request, *args, **kwargs):
                if session.offered_version and getattr(request.root, "method", None) == "initialize":
                    request.root.params.protocolVersion = session.offered_version
                return await super().send_request(request, *args, **kwargs)

        def version_rejection(exc):
            if isinstance(exc, BaseExceptionGroup):
                return any(version_rejection(child) for child in exc.exceptions)
            if isinstance(exc, httpx.HTTPStatusError) and exc.response.status_code in (401, 403):
                return False
            message = str(exc).lower()
            if isinstance(exc, httpx.HTTPStatusError):
                message += exc.response.text.lower()
            return "unsupported protocol version" in message or "unsupported_protocol_version" in message

        for offered in (None, "2025-06-18"):
            try:
                async with AsyncExitStack() as stack:
                    if self.transport == "stdio":
                        if not self.command:
                            raise ValueError("stdio transport requires a command")
                        cmd = self.command
                        cmd_args = list(self.args)
                        cmd_env = {**os.environ, **self.env}
                        try:
                            from deadfall.agent.run_context import current as current_run_ctx
                            from deadfall.sandbox.runner import get_sandbox_runner

                            sandbox = get_sandbox_runner()
                            if sandbox.config.enabled:
                                ctx = current_run_ctx.get()
                                tid = int(ctx.task_id) if ctx and getattr(ctx, "task_id", None) else 0
                                work_dir = getattr(ctx, "work_dir", "") if ctx else ""
                                wrapped = sandbox.build_stdio_mcp_argv(
                                    tid,
                                    [cmd, *cmd_args],
                                    work_dir=work_dir or os.getcwd(),
                                    extra_env=self.env,
                                )
                                cmd, cmd_args = wrapped[0], wrapped[1:]
                        except Exception:
                            log.debug("sandbox stdio MCP wrap skipped", exc_info=True)
                        streams = await stack.enter_async_context(
                            stdio_client(
                                StdioServerParameters(command=cmd, args=cmd_args, env=cmd_env)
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
                        CompatibleSession(streams[0], streams[1], read_timeout_seconds=timedelta(seconds=self.timeout_seconds))
                    )
                    self._session.offered_version = offered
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
                return
            except BaseException as exc:
                if self.transport == "http" and offered is None and not ready.done() and version_rejection(exc):
                    continue
                if not ready.done():
                    ready.set_exception(exc)
                return
            finally:
                self._session = None

    async def call_tool(self, name, arguments):
        if self._session is None:
            raise RuntimeError("MCP server is not connected")
        async with asyncio.timeout(self.timeout_seconds):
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
