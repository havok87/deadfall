"""Cross-task operations for the platform orchestration agents."""

from __future__ import annotations

import json
from types import SimpleNamespace

from deadfall.agent.run_context import scope
from deadfall.agent.tools import Tool, ToolRegistry
from deadfall.db.connection import pool
from deadfall.db.records import decoded

NAMES = (
    "list_tasks",
    "list_llm_profiles",
    "spawn_task",
    "pause_task",
    "get_task_graph",
    "list_task_findings",
    "add_task_hint",
    "get_task_worker_trace",
    "list_task_worker_traces",
    "search_task_worker_traces",
    "get_task_node_detail",
    "update_finding_report",
    "get_finding_traffic",
    "bind_finding_traffic",
)
_REPORTER = {
    "update_finding_report",
    "get_finding_traffic",
    "bind_finding_traffic",
    "get_task_node_detail",
    "list_task_findings",
    "get_task_worker_trace",
    "list_task_worker_traces",
    "search_task_worker_traces",
    "get_task_graph",
}
DEFAULT_BINDINGS = {
    name: (["auto"] if name != "bind_finding_traffic" else []) + (["reporter"] if name in _REPORTER else [])
    for name in NAMES
}
STR = {"type": "string"}
ID = {"type": "integer"}


async def _task(ident):
    row = await pool().fetchrow("SELECT * FROM tasks WHERE id=$1 AND deleted_at IS NULL", int(ident))
    if not row:
        raise ValueError("task not found")
    return dict(row)


async def _finding(ident, *, node_id=False, write=False):
    from deadfall.agent.run_context import current

    column = "node_id" if node_id else "id"
    row = await pool().fetchrow(f"SELECT * FROM findings WHERE {column}=$1", int(ident))
    if not row:
        raise ValueError("finding not found")
    ctx = current.get()
    if ctx and ctx.task_id and row["task_id"] != ctx.task_id:
        inherited = await pool().fetchval(
            "SELECT 1 FROM task_relations r JOIN tasks t ON t.id=r.source_task_id "
            "WHERE r.task_id=$1 AND r.source_task_id=$2 AND t.deleted_at IS NULL",
            ctx.task_id,
            row["task_id"],
        )
        if not inherited:
            raise ValueError("finding not available in this task context")
        if write:
            raise ValueError("inherited findings are read-only")
    return dict(row)


def _request(method="GET"):
    from starlette.requests import Request
    from deadfall.server.engine import get_engine

    return Request(
        {
            "type": "http",
            "method": method,
            "path": "/",
            "query_string": b"",
            "headers": [],
            "app": SimpleNamespace(state=SimpleNamespace(data_dir=get_engine().data_dir)),
        }
    )


def build_tools():
    result = []

    def add(name, description, properties, handler, required=()):
        async def execute(params):
            value = await handler(params)
            return value if isinstance(value, str) else json.dumps(value, default=str)

        result.append(
            Tool(name, description, {"type": "object", "properties": properties, "required": list(required)}, execute)
        )

    async def tasks(p):
        rows = await pool().fetch(
            "SELECT t.id,t.description,t.goal,t.status,t.duration_seconds AS run_seconds,t.parent_ref,"
            "COALESCE(l.name,'(active profile)') AS llm_profile FROM tasks t LEFT JOIN llm_profiles l ON l.id=t.llm_profile_id "
            "WHERE t.deleted_at IS NULL ORDER BY t.id"
        )
        return [decoded(r) for r in rows]

    async def profiles(p):
        return {
            "profiles": [
                dict(r)
                for r in await pool().fetch(
                    "SELECT id,name,model,format,is_default AS is_active FROM llm_profiles ORDER BY priority DESC,id"
                )
            ]
        }

    async def spawn(p):
        from deadfall.db.task_service import create_task
        from deadfall.server.engine import get_engine
        from deadfall.server.goal_gate import validate_goal

        goal = str(p.get("goal") or "").strip()
        validate_goal(goal)
        data = dict(p)
        parent = await _task(p["parent_ref"]) if p.get("parent_ref") else None
        if not data.get("llm_profile_id") and parent:
            data["llm_profile_id"] = parent["llm_profile_id"]
        if data.get("llm_profile_id"):
            profile = await pool().fetchrow(
                "SELECT format,api_key FROM llm_profiles WHERE id=$1", int(data["llm_profile_id"])
            )
            if not profile or (profile["format"] != "ollama" and not profile["api_key"]):
                raise ValueError("LLM profile is missing or unusable")
            data["llm_profile_id"] = int(data["llm_profile_id"])
        task = await create_task(data)
        if parent:
            await pool().execute("UPDATE tasks SET parent_ref=$2 WHERE id=$1", task["id"], str(parent["id"]))
        await get_engine().start_task(task["id"])
        return {"task_id": str(task["id"]), "status": "started"}

    async def pause(p):
        from deadfall.server.routes_task_workflows import control

        return await control(int(p["task_id"]), {"action": "pause"})

    async def delegate(p, tool_name):
        from deadfall.agent.domain_tools import register as domain_tools

        task = await _task(p["task_id"])
        reg = ToolRegistry()
        domain_tools(reg, task["exploration_id"], task["id"], task["company_id"])
        with scope(task_id=task["id"], exploration_id=task["exploration_id"], intent_id=None):
            return await reg.get(tool_name).execute(p)

    async def report(p):
        finding = await _finding(p["finding_id"], node_id=True, write=True)
        version = p.get("evidence_version")
        async with pool().acquire() as conn, conn.transaction():
            row = await conn.fetchrow("SELECT * FROM findings WHERE id=$1 FOR UPDATE", finding["id"])
            if version is None and row["evidence_version"]:
                raise ValueError("evidence_version required for a finding with captured evidence")
            if version is not None and int(version) != row["evidence_version"]:
                raise ValueError("evidence changed; read it before updating the report")
            await conn.execute(
                "UPDATE findings SET report=$2,report_evidence_version=$3 WHERE id=$1",
                row["id"],
                p["report"],
                row["evidence_version"],
            )
        return {"updated": True, "finding_id": finding["node_id"]}

    async def traffic(p):
        from deadfall.server.routes_finding_traffic import traffic as read, body, binding

        finding = await _finding(p["finding_id"])
        if p.get("binding_id"):
            ident, bid = finding["id"], int(p["binding_id"])
            side = p.get("side") or "response"
            record = await binding(ident, bid)
            preview = await body(ident, bid, _request(), side, int(p.get("offset") or 0), int(p.get("length") or 8192))
            return {
                "binding_id": str(bid),
                "head": record["req_head" if side == "request" else "resp_head"],
                "body": preview,
            }
        return await read(finding["id"])

    async def bind(p):
        from deadfall.server.routes_finding_traffic import attach
        from deadfall.db.settings import get_setting, AGENT_TRAFFIC_BINDING_DEFAULT

        if not await get_setting("agent_traffic_binding", AGENT_TRAFFIC_BINDING_DEFAULT):
            raise ValueError("automatic agent traffic binding is off")
        finding = await _finding(p["finding_id"], write=True)
        return await attach(finding["id"], p, _request("POST"))

    add("list_tasks", "List all tasks, goals, status, parent and selected model.", {}, tasks)
    add("list_llm_profiles", "List usable model profiles without API keys.", {}, profiles)
    add(
        "spawn_task",
        "Create and start an independent task; source_task_ids inherit read-only evidence.",
        {
            "description": STR,
            "goal": STR,
            "parent_ref": STR,
            "source_task_ids": {"type": "array", "items": STR},
            "llm_profile_id": ID,
            "timeout_seconds": ID,
            "plan_heartbeat_seconds": ID,
            "seed_first_intent": {"type": "boolean"},
        },
        spawn,
        ("description", "goal"),
    )
    add("pause_task", "Pause a task and stop its active agents.", {"task_id": STR}, pause, ("task_id",))
    for name, domain, extras in (
        ("get_task_graph", "graph_overview", {}),
        ("list_task_findings", "list_findings", {}),
        (
            "add_task_hint",
            "add_hint",
            {
                "text": STR,
                "hints": {"type": "array", "items": {"type": "object"}},
                "asset_ids": {"type": "array", "items": ID},
                "traffic_refs": {"type": "array", "items": {"type": "object"}},
            },
        ),
        (
            "get_task_worker_trace",
            "get_worker_trace",
            {"intent_id": ID, "q": STR, "limit": ID, "step_ids": {"type": "array", "items": ID}},
        ),
        ("list_task_worker_traces", "list_worker_traces", {"q": STR, "limit": ID}),
        ("search_task_worker_traces", "search_all_worker_traces", {"q": STR, "limit": ID}),
        ("get_task_node_detail", "node_detail", {"id": ID}),
    ):

        async def handler(p, domain=domain):
            return await delegate(p, domain)

        add(
            name,
            "Read or update the selected task's " + domain.replace("_", " ") + ".",
            {"task_id": STR, **extras},
            handler,
            ("task_id",),
        )
    add(
        "update_finding_report",
        "Write the report for the finding's exploration node ID and evidence version actually reviewed.",
        {"finding_id": ID, "report": STR, "evidence_version": ID},
        report,
        ("finding_id", "report"),
    )
    add(
        "get_finding_traffic",
        "Read captured evidence by standalone finding ID, or read a bound body segment by binding_id.",
        {"finding_id": ID, "binding_id": ID, "side": STR, "offset": ID, "length": ID},
        traffic,
        ("finding_id",),
    )
    add(
        "bind_finding_traffic",
        "Bind verified captured HTTP exchanges to a finding.",
        {"finding_id": ID, "traffic_refs": {"type": "array", "items": {"type": "object"}}, "version": ID},
        bind,
        ("finding_id", "traffic_refs"),
    )
    return result


async def register(registry, agent_key):
    rows = {r["key"]: r for r in await pool().fetch("SELECT * FROM tools WHERE system")}
    for tool in build_tools():
        row = rows.get(tool.name)
        bindings = DEFAULT_BINDINGS[tool.name]
        if row:
            bindings = json.loads(row["agents"]) if isinstance(row["agents"], str) else row["agents"]
            if not row["enabled"]:
                continue
            tool.description = row["description"] or tool.description
            saved = json.loads(row["schema"]) if isinstance(row["schema"], str) else row["schema"]
            tool.input_schema = saved or tool.input_schema
        if agent_key in bindings:
            registry.register(tool)
