from __future__ import annotations

import asyncio
import json
import logging
from dataclasses import dataclass
from typing import Any, Callable, Awaitable

import httpx

log = logging.getLogger("deadfall.agent.tools")


@dataclass
class Tool:
    name: str
    description: str
    input_schema: dict[str, Any]
    execute: Callable[[dict[str, Any]], Awaitable[str]]


class ToolRegistry:
    def __init__(self) -> None:
        self._tools: dict[str, Tool] = {}

    def register(self, tool: Tool) -> None:
        self._tools[tool.name] = tool

    def get(self, name: str) -> Tool | None:
        return self._tools.get(name)

    def all(self) -> list[Tool]:
        return list(self._tools.values())

    def copy(self) -> ToolRegistry:
        result = ToolRegistry()
        result.__dict__.update(self.__dict__)
        result._tools = dict(self._tools)
        return result

    def schemas(self) -> list[dict[str, Any]]:
        return [
            {
                "name": t.name,
                "description": t.description,
                "input_schema": t.input_schema,
            }
            for t in self._tools.values()
        ]


async def _bash(params: dict[str, Any]) -> str:
    from deadfall.agent.run_context import current
    from deadfall.agent.egress import bash_proxy_env
    from deadfall.guard.hardening import apply_child_hardening, check_shell_pipe_denylist, sealed_subprocess_env
    import os

    cmd = params["command"]
    denied = check_shell_pipe_denylist(cmd)
    if denied:
        raise PermissionError(denied)
    ctx = current.get()
    timeout = params.get("timeout", 120)
    from deadfall.sandbox.runner import get_sandbox_runner

    sandbox = get_sandbox_runner()
    if sandbox.config.enabled and ctx and ctx.task_id:
        rc, output = await sandbox.exec_command(
            ctx.task_id,
            cmd,
            work_dir=ctx.work_dir or "",
            timeout=timeout,
            kind="worker",
        )
        if rc:
            raise RuntimeError(f"command exited with status {rc}\n{output}")
        return output

    env = sealed_subprocess_env(os.environ)
    env.update(await bash_proxy_env(ctx.task_id if ctx else None, ctx.work_dir if ctx else None))
    proc = await asyncio.create_subprocess_shell(
        cmd,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.STDOUT,
        limit=1024 * 1024,
        cwd=ctx.work_dir if ctx and ctx.work_dir else None,
        start_new_session=True,
        preexec_fn=apply_child_hardening,
        env=env,
    )
    try:
        stdout, _ = await asyncio.wait_for(proc.communicate(), timeout=timeout)
    except (asyncio.TimeoutError, asyncio.CancelledError) as exc:
        import os, signal

        try:
            os.killpg(proc.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        await proc.wait()
        if isinstance(exc, asyncio.CancelledError):
            raise
        raise TimeoutError(f"command timed out after {timeout}s")
    output = stdout.decode(errors="replace")[:100_000]
    if proc.returncode:
        raise RuntimeError(f"command exited with status {proc.returncode}\n{output}")
    return output


async def _read_file(params: dict[str, Any]) -> str:
    from pathlib import Path

    from deadfall.agent.run_context import current

    ctx = current.get()
    path = Path(params["path"])
    if not path.is_absolute() and ctx and ctx.work_dir:
        path = Path(ctx.work_dir) / path
    if not path.exists():
        return f"error: {path} not found"
    text = path.read_text(errors="replace")
    offset = params.get("offset", 0)
    limit = params.get("limit", 2000)
    lines = text.splitlines()
    selected = lines[offset : offset + limit]
    return "\n".join(f"{i + offset + 1}\t{line}" for i, line in enumerate(selected))


async def _write_file(params: dict[str, Any]) -> str:
    from pathlib import Path

    from deadfall.agent.run_context import current

    ctx = current.get()
    path = Path(params["path"])
    if not path.is_absolute() and ctx and ctx.work_dir:
        path = Path(ctx.work_dir) / path
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(params["content"])
    return f"wrote {path}"


async def _http_request(params: dict[str, Any]) -> str:
    from deadfall.agent.run_context import current
    from deadfall.agent.egress import execution_proxy, execution_headers, target_user_agent

    ctx = current.get()
    task_id = ctx.task_id if ctx else None
    work_dir = ctx.work_dir if ctx else None
    proxy = await execution_proxy(task_id, work_dir)
    method = params.get("method", "GET").upper()
    url = params["url"]
    headers = {**params.get("headers", {}), **await execution_headers(task_id, work_dir, proxy=proxy)}
    if not any(name.lower() == "user-agent" for name in headers):
        headers["User-Agent"] = await target_user_agent(task_id)
    body = params.get("body")
    timeout = params.get("timeout", 30)
    from deadfall.egress import transport
    async with httpx.AsyncClient(
        transport=transport("http_request", proxy=proxy or None, verify=False, retry=False, share=False),
        follow_redirects=True, trust_env=False,
    ) as client:
        resp = await client.request(
            method,
            url,
            headers=headers,
            content=body,
            timeout=timeout,
        )
    head = f"HTTP {resp.status_code}\n"
    for k, v in resp.headers.items():
        head += f"{k}: {v}\n"
    body_text = resp.text[:50_000]
    return head + "\n" + body_text


async def _dns_lookup(params: dict[str, Any]) -> str:
    import socket

    hostname = params["hostname"]
    record_type = params.get("type", "A")
    try:
        if record_type in ("A", "AAAA"):
            family = socket.AF_INET if record_type == "A" else socket.AF_INET6
            results = await asyncio.get_event_loop().getaddrinfo(hostname, None, family=family)
            addrs = sorted({r[4][0] for r in results})
            return "\n".join(addrs) if addrs else "no results"
        return f"unsupported record type: {record_type}"
    except socket.gaierror as e:
        return f"dns error: {e}"


async def _digest(params: dict[str, Any]) -> str:
    """Summarize text for context compaction."""
    text = params["text"]
    max_len = params.get("max_length", 500)
    if len(text) <= max_len:
        return text
    return text[:max_len] + "\n[truncated]"


async def _insert_asset(params: dict[str, Any], *, exploration_id: str, company_id: int | None) -> str:
    from deadfall.db.asset_service import upsert_asset
    from deadfall.db.connection import pool

    kind = params.get("type") or params.get("kind")
    value = params.get("value", "")
    asset = dict(params.get("metadata") or {})
    asset["type"] = kind
    field = {
        "root_domain": "domain",
        "subdomain": "domain",
        "ip": "ip",
        "service": "url",
        "endpoint": "url",
        "app": "app_name",
    }.get(kind)
    if not field:
        raise ValueError("invalid asset kind")
    asset.setdefault(field, value)
    if company_id:
        asset["company_id"] = company_id
    task_id = (
        await pool().fetchval(
            "SELECT id FROM tasks WHERE exploration_id=$1 AND deleted_at IS NULL ORDER BY id LIMIT 1",
            int(exploration_id),
        )
        if exploration_id and str(exploration_id).isdigit()
        else None
    )
    if task_id:
        asset["task_ids"] = [task_id]
    from deadfall.agent.run_context import current

    ctx = current.get()
    owner = int(params.get("intent_id") or (ctx.intent_id if ctx else 0) or 0)
    async with pool().acquire() as conn, conn.transaction():
        if owner:
            valid = await conn.fetchval(
                "SELECT EXISTS(SELECT 1 FROM exploration_nodes WHERE id=$1 AND exploration_id=$2 AND kind='intent')",
                owner,
                int(exploration_id or 0),
            )
            if not valid:
                raise ValueError("intent_id must belong to this task")
        elif task_id:
            owner = await conn.fetchval(
                "SELECT id FROM exploration_nodes WHERE exploration_id=$1 AND kind='fact' AND state='origin' ORDER BY id LIMIT 1",
                int(exploration_id),
            )
        row = await upsert_asset(asset, task_id=task_id or 0, source="agent", source_node_id=owner, connection=conn)
        if owner:
            await conn.execute(
                "INSERT INTO exploration_anchors(node_id,asset_id) VALUES($1,$2) ON CONFLICT DO NOTHING",
                owner,
                row["id"],
            )
        if task_id:
            import ipaddress
            from urllib.parse import urlparse

            domain = row.get("domain") or urlparse(row.get("url") or "").hostname
            ip = row.get("ip")
            if domain:
                try:
                    ip = str(ipaddress.ip_address(domain))
                    domain = None
                except ValueError:
                    pass
            if ip:
                await conn.execute(
                    "INSERT INTO task_scope(task_id,kind,net,source) VALUES($1,'ip',$2,'auto') ON CONFLICT DO NOTHING",
                    task_id,
                    ipaddress.ip_network(ip, strict=False),
                )
            elif domain:
                await conn.execute(
                    "INSERT INTO task_scope(task_id,kind,domain,source) VALUES($1,$2,$3,'auto') ON CONFLICT DO NOTHING",
                    task_id,
                    "root_domain" if kind == "root_domain" else "subdomain",
                    domain,
                )
    return json.dumps({"status": "created", "asset": row}, default=str)


async def _insert_finding(
    params: dict[str, Any],
    *,
    exploration_id: str,
    task_id: int | None = None,
) -> str:
    from deadfall.agent.finding_recorder import record_finding
    from deadfall.agent.run_context import current
    from deadfall.db.settings import get_setting, AGENT_TRAFFIC_BINDING_DEFAULT

    ctx = current.get()
    binding_enabled = await get_setting("agent_traffic_binding", AGENT_TRAFFIC_BINDING_DEFAULT)

    if task_id is None:
        from deadfall.db.connection import pool

        task_id = await pool().fetchval(
            "SELECT id FROM tasks WHERE exploration_id=$1 AND deleted_at IS NULL ORDER BY id LIMIT 1",
            int(exploration_id),
        )
        if task_id is None:
            raise ValueError("finding requires an existing task")
    finding_id = await record_finding(
        task_id,
        vulnclass=params.get("vulnclass", "unknown"),
        name=params.get("name") or params.get("title", ""),
        evidence=params.get("evidence", ""),
        severity=params.get("severity", "info"),
        summary=params.get("summary") or params.get("recommendation", ""),
        counterevidence=params.get("counterevidence", ""),
        confidence_rationale=params.get("confidence_rationale", ""),
        asset_ids=params.get("asset_ids"),
        node_id=params.get("node_id"),
        intent_id=params.get("intent_id") or (ctx.intent_id if ctx else None),
        worker=ctx.agent_key if ctx else "",
        traffic_refs=params.get("traffic_refs") if binding_enabled else None,
        evidence_hint_id=params.get("evidence_hint_id") if binding_enabled else None,
    )
    if finding_id:
        from deadfall.db.connection import pool
        from deadfall.agent.finding_dedup import advisory_duplicate_check

        finding_node_id = await pool().fetchval("SELECT node_id FROM findings WHERE id=$1", finding_id)
        result: dict[str, Any] = {"status": "created", "finding_id": finding_id, "finding_node_id": finding_node_id}
        try:
            existing_rows = await pool().fetch(
                "SELECT id,vulnclass,name,severity,summary,evidence,asset_ids FROM findings "
                "WHERE task_id=$1 AND id<>$2 ORDER BY id DESC LIMIT 50",
                task_id,
                finding_id,
            )
            if existing_rows:
                from deadfall.server.conversation_runtime import get_runtime

                runtime_pool = getattr(get_runtime(), "pool", None)
                advisory = await advisory_duplicate_check(
                    runtime_pool,
                    {
                        "vulnclass": params.get("vulnclass", "unknown"),
                        "name": params.get("name") or params.get("title", ""),
                        "severity": params.get("severity", "info"),
                        "summary": params.get("summary") or params.get("recommendation", ""),
                        "evidence": params.get("evidence", ""),
                        "asset_ids": params.get("asset_ids") or [],
                    },
                    [dict(r) for r in existing_rows],
                )
                if advisory:
                    result["advisory_duplicate"] = advisory
        except Exception:
            pass
        return json.dumps(result)
    return json.dumps({"status": "duplicate"})


def build_default_registry(
    *,
    exploration_id: str = "",
    company_id: int | None = None,
    task_id: int | None = None,
) -> ToolRegistry:
    reg = ToolRegistry()

    reg.register(
        Tool(
            name="bash",
            description="Execute a shell command",
            input_schema={
                "type": "object",
                "properties": {
                    "command": {"type": "string"},
                    "timeout": {"type": "integer"},
                },
                "required": ["command"],
            },
            execute=_bash,
        )
    )

    reg.register(
        Tool(
            name="read_file",
            description="Read a file from disk",
            input_schema={
                "type": "object",
                "properties": {
                    "path": {"type": "string"},
                    "offset": {"type": "integer"},
                    "limit": {"type": "integer"},
                },
                "required": ["path"],
            },
            execute=_read_file,
        )
    )

    reg.register(
        Tool(
            name="write_file",
            description="Write content to a file",
            input_schema={
                "type": "object",
                "properties": {
                    "path": {"type": "string"},
                    "content": {"type": "string"},
                },
                "required": ["path", "content"],
            },
            execute=_write_file,
        )
    )

    reg.register(
        Tool(
            name="http_request",
            description="Make an HTTP request",
            input_schema={
                "type": "object",
                "properties": {
                    "url": {"type": "string"},
                    "method": {"type": "string"},
                    "headers": {"type": "object"},
                    "body": {"type": "string"},
                    "timeout": {"type": "integer"},
                },
                "required": ["url"],
            },
            execute=_http_request,
        )
    )

    reg.register(
        Tool(
            name="dns_lookup",
            description="Resolve a hostname",
            input_schema={
                "type": "object",
                "properties": {
                    "hostname": {"type": "string"},
                    "type": {"type": "string", "enum": ["A", "AAAA"]},
                },
                "required": ["hostname"],
            },
            execute=_dns_lookup,
        )
    )

    reg.register(
        Tool(
            name="insert_asset",
            description="Record a discovered asset (host, service, URL)",
            input_schema={
                "type": "object",
                "properties": {
                    "kind": {"type": "string"},
                    "value": {"type": "string"},
                    "metadata": {"type": "object"},
                },
                "required": ["kind", "value"],
            },
            execute=lambda p: _insert_asset(p, exploration_id=exploration_id, company_id=company_id),
        )
    )

    reg.register(
        Tool(
            name="insert_finding",
            description="Record a security finding",
            input_schema={
                "type": "object",
                "properties": {
                    "vulnclass": {"type": "string"},
                    "severity": {"type": "string", "enum": ["info", "low", "medium", "high", "critical"]},
                    "title": {"type": "string"},
                    "evidence": {"type": "string"},
                    "asset": {"type": "string"},
                    "recommendation": {"type": "string"},
                },
                "required": ["vulnclass", "title", "evidence"],
            },
            execute=lambda p: _insert_finding(p, exploration_id=exploration_id, task_id=task_id),
        )
    )

    reg.register(
        Tool(
            name="digest",
            description="Summarize text to save context window space",
            input_schema={
                "type": "object",
                "properties": {
                    "text": {"type": "string"},
                    "max_length": {"type": "integer"},
                },
                "required": ["text"],
            },
            execute=_digest,
        )
    )

    from deadfall.agent.domain_tools import register

    register(reg, int(exploration_id or 0), task_id or 0, company_id)
    return reg
