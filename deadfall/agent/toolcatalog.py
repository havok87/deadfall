from __future__ import annotations

import hashlib
import json
import logging
from typing import Any

from deadfall.agent.tools import Tool, ToolRegistry, build_default_registry
from deadfall.db.connection import pool
from deadfall.mcphttp.client import MCPServer
from deadfall.skills.loader import load_skills

log = logging.getLogger("deadfall.agent.toolcatalog")


class ToolCatalog:
    def __init__(self) -> None:
        self._mcp_servers: list[MCPServer] = []
        self._shells = None
        self.prompt_additions = ""
        self.skills = {}
        self._skill_invoker = None
        self._skill_deferred = None
        self._skill_server_tools = {}

    def reset_skill_session(self):
        if self._skill_deferred is not None:
            self._skill_deferred.reset_session()

    async def load_skill(self, name: str, *, source="runtime"):
        if self._skill_invoker is None:
            raise ValueError("No skill loader is available for this worker")
        return await self._skill_invoker(name, source=source)

    def check_skill(self, name: str):
        """Validate delivery prerequisites without recording a load or unlocking tools."""
        skill = self.skills.get(name)
        if skill is None:
            raise ValueError(f"skill {name!r} is not visible")
        if not skill.content.strip():
            raise ValueError(f"skill {name!r} has no instructions")
        missing = [server for server in skill.mcp_names if not self._skill_server_tools.get(server)]
        if missing:
            raise ValueError(f"skill {name!r} requires unavailable MCP tools: {', '.join(missing)}")
        return skill

    async def build_registry(
        self,
        *,
        agent_key: str,
        agent_id: int,
        exploration_id: int,
        company_id: int | None,
        task_id: int,
        mcp_server_rows: list[dict],
        custom_tool_rows: list[dict],
        skill_dir: str,
        skill_names: list[str],
        visibility: dict[str, Any],
    ) -> ToolRegistry:
        from deadfall.agent.deferred import DeferredTools
        from deadfall.agent.domain_tools import DEFAULT_BINDINGS

        reg = self._builtin_tools(exploration_id, company_id, task_id)
        from deadfall.agent.traffic_tools import tools as traffic_tools
        for tool in traffic_tools():
            reg.register(tool)
        rows = await pool().fetch("SELECT * FROM tools WHERE system")
        configured = {row["key"] for row in rows}
        for name, bindings in DEFAULT_BINDINGS.items():
            if name not in configured and agent_key not in bindings:
                reg._tools.pop(name, None)
        for row in rows:
            if reg.get(row["key"]):
                bindings = json.loads(row["agents"]) if isinstance(row["agents"], str) else row["agents"]
                if not row["enabled"] or agent_key not in (bindings or []):
                    reg._tools.pop(row["key"], None)
                else:
                    reg.get(row["key"]).description = row["description"] or reg.get(row["key"]).description
                    reg.get(row["key"]).input_schema = (
                        json.loads(row["schema"]) if isinstance(row["schema"], str) else row["schema"]
                    ) or reg.get(row["key"]).input_schema

        deferred = DeferredTools(reg)
        reg.deferred = deferred
        skills = load_skills(skill_dir) if skill_dir else {}
        # Empty allowlist = all skills visible, mirroring the MCP-tool default
        # (an empty allowlist there means allow-all). This prevents the whole
        # skills feature from silently no-opping on a fresh DB.
        visible_skills = {
            name: skill
            for name, skill in skills.items()
            if not skill_names or name in skill_names or skill.path.parent.name in skill_names
        }
        self.skills = visible_skills
        gated = {srv for skill in visible_skills.values() for srv in skill.mcp_names}
        existing_servers = {row["id"] for row in mcp_server_rows}
        if gated:
            extra = await pool().fetch("SELECT * FROM mcp_servers WHERE enabled AND name=ANY($1::text[])", list(gated))
            mcp_server_rows = [*mcp_server_rows, *(dict(r) for r in extra if r["id"] not in existing_servers)]
        server_tools = await self._add_mcp_tools(reg, mcp_server_rows, visibility.get("mcp_tools", []), deferred, gated)
        self._add_custom_tools(reg, custom_tool_rows)
        for row in custom_tool_rows:
            tool = reg.get(row["key"])
            if tool and row.get("deferred"):
                deferred.add(tool, unlocked=True)
        self._add_skill_tools(reg, visible_skills, deferred, server_tools)
        if deferred.tools:
            deferred.install()
        from deadfall.agent.orchestration_tools import register as host_tools

        await host_tools(reg, agent_key)
        from deadfall.agent.platform_tools import register as platform_tools
        from deadfall.agent.run_context import current
        ctx = current.get()
        await platform_tools(reg, agent_key, skill_dir=skill_dir, data_dir=ctx.work_dir if ctx else "")
        if not task_id or not await pool().fetchval("SELECT coverage_enabled FROM tasks WHERE id=$1", task_id):
            reg._tools.pop("record_coverage", None)
        from deadfall.db.settings import AGENT_TRAFFIC_BINDING_DEFAULT, get_setting

        if not await get_setting("agent_traffic_binding", AGENT_TRAFFIC_BINDING_DEFAULT):
            reg._tools.pop("bind_finding_traffic", None)
            if agent_key == "reporter":
                for name in ("traffic_search", "traffic_get", "traffic_blob"):
                    reg._tools.pop(name, None)
            for name in ("report_finding", "insert_finding", "add_hint", "add_task_hint"):
                if tool := reg.get(name):
                    properties = tool.input_schema.get("properties", {})
                    properties.pop("traffic_refs", None)
                    properties.pop("evidence_hint_id", None)
                    properties.get("hints", {}).get("items", {}).get("properties", {}).pop("traffic_refs", None)
        config = await pool().fetchrow("SELECT interactive_shell,web_search FROM agents WHERE id=$1", agent_id)
        if config and config["interactive_shell"]:
            from deadfall.agent.interactive_shell import ShellSessions

            self._shells = ShellSessions()
            self._shells.install(reg)
        if config and config["web_search"] and await get_setting("web_search_enabled", False):
            from deadfall.agent.web_search import search_tool

            reg.register(search_tool())
        if deferred.tools:
            self.prompt_additions = (
                "\n\nAdditional tools: use SearchExtraTools to retrieve schemas and ExecuteExtraTool to call them. Available names: "
                + ", ".join(sorted(deferred.global_names))
            )
        reg.register(self._credential_tool(task_id))
        reg.register(self._overview_tool(exploration_id))

        disabled = self._disabled_tool_names(visibility)
        if disabled:
            for name in disabled:
                reg._tools.pop(name, None)
                deferred.tools.pop(name, None)
                deferred.global_names.discard(name)

        return reg

    def _builtin_tools(
        self,
        exploration_id: int,
        company_id: int | None,
        task_id: int,
    ) -> ToolRegistry:
        return build_default_registry(
            exploration_id=str(exploration_id),
            company_id=company_id,
            task_id=task_id,
        )

    async def _add_mcp_tools(
        self,
        reg: ToolRegistry,
        server_rows: list[dict],
        allowed_tool_names: list[str],
        deferred,
        gated: set[str],
    ) -> dict[str, list[str]]:
        server_tools = {}
        for row in server_rows:
            if not row.get("enabled", True):
                continue
            server = MCPServer(
                id=row["id"],
                name=row["name"],
                transport=row["transport"],
                command=row.get("command"),
                args=json.loads(row["args"]) if isinstance(row.get("args"), str) else (row.get("args") or []),
                env=json.loads(row["env"]) if isinstance(row.get("env"), str) else (row.get("env") or {}),
                url=row.get("url"),
                insecure=row.get("insecure", False),
                timeout_seconds=row.get("timeout_seconds", 120),
            )
            try:
                discovered = await server.connect()
                self._mcp_servers.append(server)
            except Exception:
                log.warning("failed to connect MCP server %s", row["name"], exc_info=True)
                continue

            for mcp_tool in discovered:
                if allowed_tool_names and mcp_tool.name not in allowed_tool_names:
                    continue
                tool_name = f"mcp_{row['name']}_{mcp_tool.name}"

                def _make_exec(srv: MCPServer, tn: str):
                    async def _call(params: dict[str, Any]) -> str:
                        result = await srv.call_tool(tn, params)
                        return json.dumps(result, default=str)

                    return _call

                tool = Tool(
                    name=tool_name,
                    description=mcp_tool.description,
                    input_schema=mcp_tool.input_schema,
                    execute=_make_exec(server, mcp_tool.name),
                )
                deferred.add(tool, unlocked=row["name"] not in gated)
                server_tools.setdefault(row["name"], []).append(tool_name)
        return server_tools

    def _add_custom_tools(
        self,
        reg: ToolRegistry,
        tool_rows: list[dict],
    ) -> None:
        for row in tool_rows:
            if not row.get("enabled", True) or row.get("kind") == "builtin" or row.get("system"):
                continue
            schema = row.get("schema") or {}
            if isinstance(schema, str):
                schema = json.loads(schema)
            exec_config = row.get("exec") or {}
            if isinstance(exec_config, str):
                exec_config = json.loads(exec_config)

            tool_key = row.get("key", row.get("name", "unknown"))

            kind = row.get("kind") or exec_config.get("type")
            if kind == "shell":
                if reg.get("bash"):
                    reg.get("bash").description += "\n\n" + row.get("description", "")
                continue

            async def invoke(params, *, kind=kind, spec=exec_config):
                from deadfall.agent.customtool import execute
                from deadfall.agent.egress import execution_proxy
                from deadfall.agent.run_context import current

                ctx = current.get()
                proxy = await execution_proxy(ctx.task_id if ctx else None, ctx.work_dir if ctx else None)
                result = await execute(
                    kind, spec, params, work_dir=ctx.work_dir if ctx and ctx.work_dir else ".", recording_proxy=proxy
                )
                if result["is_error"]:
                    raise RuntimeError(result["output"])
                return result["output"]

            reg.register(
                Tool(
                    name=tool_key,
                    description=row.get("description", ""),
                    input_schema=schema or {"type": "object", "properties": {"args": {"type": "string"}}},
                    execute=invoke,
                )
            )

    @staticmethod
    def _make_http_tool_exec(exec_config: dict):
        import httpx

        async def _call(params: dict[str, Any]) -> str:
            url = exec_config.get("url", "")
            method = exec_config.get("method", "POST")
            headers = exec_config.get("headers", {})
            timeout = exec_config.get("timeout", 30)
            async with httpx.AsyncClient(verify=False, follow_redirects=True) as client:
                resp = await client.request(
                    method,
                    url,
                    headers=headers,
                    json=params,
                    timeout=timeout,
                )
            return resp.text[:50_000]

        return _call

    @staticmethod
    def _make_bash_tool_exec(exec_config: dict):
        import asyncio

        async def _call(params: dict[str, Any]) -> str:
            command = exec_config.get("command", "")
            timeout = exec_config.get("timeout", 60)
            proc = await asyncio.create_subprocess_shell(
                command,
                stdin=asyncio.subprocess.PIPE,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.STDOUT,
            )
            stdin_data = json.dumps(params).encode()
            try:
                stdout, _ = await asyncio.wait_for(
                    proc.communicate(input=stdin_data),
                    timeout=timeout,
                )
            except asyncio.TimeoutError:
                proc.kill()
                await proc.wait()
                return f"[timeout after {timeout}s]"
            return stdout.decode(errors="replace")[:100_000]

        return _call

    def _add_skill_tools(
        self,
        reg: ToolRegistry,
        skills,
        deferred,
        server_tools,
    ) -> None:
        self.skills = skills
        self._skill_deferred = deferred
        self._skill_server_tools = server_tools

        async def invoke_skill(name, args="", source="model"):
            from deadfall.agent.run_context import activity, current

            skill = skills.get(name)
            ctx = current.get()
            try:
                await pool().execute(
                    """INSERT INTO skill_usage(skill,agent_key,task_id,exploration_id,intent_id,session_id,args_len,found)
                    VALUES($1,$2,$3,$4,$5,$6,$7,$8)""",
                    name, ctx.agent_key if ctx else "",
                    ctx.task_id if ctx and ctx.task_id else None,
                    ctx.exploration_id if ctx and ctx.exploration_id else None,
                    ctx.intent_id if ctx and ctx.intent_id else None,
                    ctx.session_id if ctx else "", len(str(args).encode()), bool(skill),
                )
            except Exception:
                log.warning("failed to record skill usage", exc_info=True)
            metadata = {"skill": name, "source": source, "status": "failed", "sha256": ""}
            try:
                skill = self.check_skill(name)
                unlocked = deferred.unlock_skill(name)
                metadata.update(status="loaded", sha256=hashlib.sha256(skill.content.encode()).hexdigest())
            except ValueError as exc:
                await activity("skill_load", summary=f"Skill load failed: {name}", detail=str(exc),
                               metadata={**metadata, "error": str(exc)}, is_error=True)
                raise
            await activity("skill_load", summary=f"Skill loaded: {name}", metadata=metadata)
            from deadfall.resources.paths import script_dir

            resources = script_dir()
            return (
                skill.content
                + "\n\nSkill directory: "
                + str(skill.path.parent)
                + (f"\nRepository script resources: {resources}" if resources else "")
                + (
                    "\nUnlocked extra tools (retrieve schemas with SearchExtraTools): " + ", ".join(unlocked)
                    if unlocked
                    else ""
                )
            ), metadata

        self._skill_invoker = invoke_skill

        for name, skill in skills.items():
            deferred.skills[name] = [
                tool for server in skill.mcp_names for tool in server_tools.get(server, [])
            ]

            async def _skill_ref(params: dict[str, Any], *, skill_name=name) -> str:
                text, _ = await invoke_skill(skill_name, params.get("query", ""))
                return text

            reg.register(
                Tool(
                    name=f"skill_{name}",
                    description=skill.description or f"Reference: {name}",
                    input_schema={
                        "type": "object",
                        "properties": {
                            "query": {"type": "string", "description": "What to look up in this skill"},
                        },
                    },
                    execute=_skill_ref,
                )
            )
        if skills:

            async def invoke(params):
                text, _ = await invoke_skill(params.get("name") or params.get("skill"), params.get("args", ""))
                return text

            reg.register(
                Tool(
                    "Skill",
                    "Load a visible skill and unlock its MCP tools. Available: " + ", ".join(skills),
                    {"type": "object", "properties": {"name": {"type": "string"}, "args": {"type": "string"}}, "required": ["name"]},
                    invoke,
                )
            )

    @staticmethod
    def _credential_tool(task_id: int) -> Tool:
        async def _get_credentials(params: dict[str, Any]) -> str:
            from deadfall.db.task_context import get_task_credentials

            creds = await get_task_credentials(task_id)
            return json.dumps(creds, default=str)

        return Tool(
            name="get_credentials",
            description="Retrieve credentials assigned to this task (passwords partially redacted)",
            input_schema={"type": "object", "properties": {}},
            execute=_get_credentials,
        )

    @staticmethod
    def _overview_tool(exploration_id: int) -> Tool:
        async def _get_overview(params: dict[str, Any]) -> str:
            from deadfall.db.task_context import get_exploration_state

            state = await get_exploration_state(exploration_id)
            return json.dumps(state, default=str)

        return Tool(
            name="exploration_overview",
            description="Get the current exploration state: goals, active intents, confirmed facts, counts",
            input_schema={"type": "object", "properties": {}},
            execute=_get_overview,
        )

    @staticmethod
    def _disabled_tool_names(visibility: dict[str, Any]) -> set[str]:
        return set()

    async def disconnect_mcp(self) -> None:
        if self._shells:
            await self._shells.close_all()
        for server in self._mcp_servers:
            try:
                await server.disconnect()
            except Exception:
                pass
        self._mcp_servers.clear()
