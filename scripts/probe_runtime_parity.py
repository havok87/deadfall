#!/usr/bin/env python3
"""Reproduce port integration failures without calling live LLMs or targets.

Use only a disposable PostgreSQL database initialized with the port schema.
The only fake boundaries are LLM responses and a harmless tool callback. The
application, HTTP routing, SDK, PostgreSQL, and SQLite are the real components.
The normal application lifespan is probed separately: HTTP probes deliberately
bypass it to expose further failures even if startup is broken.
"""

from __future__ import annotations

import argparse
import asyncio
import importlib
import inspect
import json
import os
import sys
import tempfile
import warnings
from importlib.metadata import version
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))


async def run(dsn: str) -> dict:
    import httpx

    from deadfall.agent.planner import ExplorationGraph, PlannerAgent
    from deadfall.agent.session import AgentSession
    from deadfall.agent.tools import Tool, ToolRegistry
    from deadfall.db.connection import close_pool, init_pool
    from deadfall.guard.guard import Guard
    from deadfall.intercept.engine import Interceptor
    from deadfall.llmpool.pool import LLMPool, LLMProfile, ProviderKind
    from deadfall.llmpool.provider import AnthropicProvider, Chunk, OpenAIProvider
    from deadfall.server.app import create_app
    from deadfall.server.auth import require_auth
    from deadfall.traffic.proxy import TrafficEntry
    from deadfall.traffic.store import TrafficStore

    result = {
        "checks": [],
        "environment": {
            "python": sys.version,
            "packages": {
                name: version(name) for name in ("fastapi", "httpx", "asyncpg", "aiosqlite", "anthropic", "openai")
            },
        },
        "notes": [
            "HTTP checks bypass lifespan and override authentication to inspect routing and database contracts.",
            "No live LLM calls, notification deliveries, or penetration-testing commands are made.",
            "Passing checks cover only their stated case; this is not an exhaustive behavioral parity suite.",
        ],
    }

    async def check(name, callback):
        try:
            detail = callback()
            if inspect.isawaitable(detail):
                detail = await detail
            result["checks"].append({"name": name, "status": "passed", "detail": detail})
        except Exception as exc:
            result["checks"].append(
                {
                    "name": name,
                    "status": "failed",
                    "error_type": type(exc).__name__,
                    "error": str(exc),
                }
            )

    def import_sources():
        failures = []
        paths = sorted((ROOT / "deadfall").rglob("*.py"))
        for path in paths:
            name = ".".join(path.relative_to(ROOT).with_suffix("").parts)
            if name.endswith(".__init__"):
                name = name[:-9]
            try:
                importlib.import_module(name)
            except Exception as exc:
                failures.append(f"{path.relative_to(ROOT)}: {type(exc).__name__}: {exc}")
        assert not failures, "; ".join(failures)
        return {"source_files": len(paths)}

    await check("all_production_modules_import_with_installed_dependencies", import_sources)

    with tempfile.TemporaryDirectory(prefix="deadfall-runtime-parity-") as temp_dir:
        await check(
            "app_factory_accepts_cli_arguments",
            lambda: bool(create_app(data_dir=temp_dir, proxy_addr="", skill_dir=temp_dir)),
        )

        os.environ["DEADFALL_PG_DSN"] = dsn
        app = create_app()

        async def startup():
            try:
                async with app.router.lifespan_context(app):
                    return "started"
            finally:
                await close_pool()

        await check("real_application_lifespan_starts", startup)

        def workspace_boundary():
            from fastapi import HTTPException

            from deadfall.server import routes_workspace

            original_base_dir = routes_workspace.base_dir
            routes_workspace.base_dir = lambda: Path(temp_dir)
            try:
                try:
                    escaped = routes_workspace._resolve("../workspace-other/probe")
                except HTTPException:
                    return "Sibling directory rejected"
                raise AssertionError(f"Sibling directory accepted outside workspace: {escaped.name}")
            finally:
                routes_workspace.base_dir = original_base_dir

        await check("workspace_rejects_sibling_directory_escape", workspace_boundary)
        await init_pool(dsn)
        app.dependency_overrides[require_auth] = lambda: {"sub": "local-audit"}

        with warnings.catch_warnings(record=True) as caught:
            schema = app.openapi()
        result["actual_openapi"] = {
            "paths": sorted(schema["paths"]),
            "method_path_count": sum(
                method.upper() in {"GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"}
                for item in schema["paths"].values()
                for method in item
            ),
            "warnings": [str(w.message) for w in caught],
        }

        try:
            async with httpx.AsyncClient(
                transport=httpx.ASGITransport(app=app),
                base_url="http://local-audit",
            ) as client:

                async def get_ok(path):
                    response = await client.get(path)
                    assert response.status_code == 200, f"HTTP {response.status_code}: {response.text[:200]}"
                    return {"status_code": response.status_code, "body": response.json()}

                for path in (
                    "/api/health",
                    "/api/api/health",
                    "/api/tasks",
                    "/api/task-categories",
                    "/api/api/agents",
                    "/api/assets",
                    "/api/api/conversations",
                    "/api/api/stats",
                    "/api/traffic",
                    "/api/api/traffic",
                ):
                    await check(f"GET {path}", lambda path=path: get_ok(path))

                async def create_task():
                    response = await client.post(
                        "/api/tasks",
                        json={
                            "name": "local parity probe",
                            "description": "Local integration probe",
                            "goal": "Verify exploration creation without running any agents",
                            "timeout_seconds": 300,
                        },
                    )
                    assert response.status_code == 201, f"HTTP {response.status_code}: {response.text[:200]}"
                    task = response.json()
                    assert task.get("exploration_id"), "Created task has no exploration_id"
                    return task

                await check("creating_a_task_creates_its_exploration", create_task)
        finally:
            await close_pool()

        # A genuine SDK instance with an in-memory HTTP transport guarantees no
        # provider request escapes the process.
        async def anthropic_stream():
            async def reject_network(*args, **kwargs):
                raise AssertionError("Unexpected SDK HTTP call during argument validation")

            provider = AnthropicProvider(api_key="local-audit-dummy")
            # Keep the installed SDK's own transport implementation. Only block
            # its final HTTP operation; validate the real messages.stream call.
            provider._client.messages._post = reject_network
            try:
                async for _ in provider.complete([{"role": "user", "content": "hello"}], model="local-audit"):
                    pass
            finally:
                await provider.close()

        await check("anthropic_provider_accepts_its_sdk_arguments", anthropic_stream)

        async def openai_tool_messages():
            captured = {}

            def capture_request(request):
                captured.update(json.loads(request.content))
                return httpx.Response(
                    200,
                    headers={"content-type": "text/event-stream"},
                    text='data: {"id":"x","object":"chat.completion.chunk","created":0,"model":"audit",'
                    '"choices":[{"index":0,"delta":{"content":"done"},"finish_reason":"stop"}]}\n\ndata: [DONE]\n\n',
                )

            import openai

            provider = OpenAIProvider(api_key="local-audit-dummy")
            await provider.close()
            provider._client = openai.AsyncOpenAI(
                api_key="local-audit-dummy",
                http_client=httpx.AsyncClient(transport=httpx.MockTransport(capture_request)),
                max_retries=0,
            )
            try:
                messages = [
                    {
                        "role": "assistant",
                        "content": [
                            {"type": "tool_use", "id": "call-1", "name": "probe", "input": {}},
                        ],
                    },
                    {
                        "role": "user",
                        "content": [
                            {"type": "tool_result", "tool_use_id": "call-1", "content": "ok"},
                        ],
                    },
                ]
                async for _ in provider.complete(messages, model="local-audit"):
                    pass
                sent = captured["messages"]
                assert sent[0].get("tool_calls") and sent[1]["role"] == "tool", (
                    f"OpenAI request contains untranslated Anthropic tool blocks: {sent}"
                )
            finally:
                await provider.close()

        await check("openai_provider_translates_tool_history", openai_tool_messages)

        async def inline_tool_arguments():
            class InlineToolPool:
                async def complete(self, *args, **kwargs):
                    yield Chunk(tool_name="probe", tool_use_id="call-1", tool_input_json='{"value":7}')

            session = AgentSession(pool=InlineToolPool(), registry=ToolRegistry())
            _, calls = await session._llm_turn()
            assert calls[0]["input"] == {"value": 7}, f"Tool arguments were lost: {calls}"

        await check("streamed_tool_name_and_arguments_in_same_chunk_survive", inline_tool_arguments)

        async def retries_stream_failure():
            attempts = 0

            class FailsOnce:
                async def complete(self, *args, **kwargs):
                    nonlocal attempts
                    attempts += 1
                    if attempts == 1:
                        raise ConnectionError("local simulated stream failure before output")
                    yield Chunk(delta_text="recovered")

            pool = LLMPool()
            pool.add(LLMProfile(name="local-audit", kind=ProviderKind.OPENAI, model="local-audit"))
            pool._providers["local-audit"] = FailsOnce()
            try:
                chunks = [chunk.delta_text async for chunk in pool.complete([{"role": "user", "content": "hi"}])]
            except ConnectionError as exc:
                raise AssertionError(f"Stream failure escaped retry after {attempts} attempt: {exc}") from exc
            assert chunks == ["recovered"] and attempts == 2

        await check("llm_pool_retries_stream_start_failures", retries_stream_failure)

        async def approval_rule():
            interceptor = Interceptor()
            interceptor.load_rules(
                [
                    {
                        "id": 1,
                        "name": "local audit approval",
                        "match_type": "string",
                        "pattern": "probe_only",
                        "action": "ask",
                    }
                ]
            )
            called = []

            async def harmless_tool(params):
                called.append(params)
                return "No command was executed; this is an in-memory callback."

            registry = ToolRegistry()
            registry.register(Tool(name="bash", description="Harmless probe", input_schema={}, execute=harmless_tool))
            session = AgentSession(pool=None, registry=registry, hooks=Guard(interceptor).hooks())
            await session._execute_tools(
                [
                    {
                        "id": "call-1",
                        "name": "bash",
                        "input": {"command": "probe_only"},
                    }
                ]
            )
            assert not called, "The tool callback executed even though its rule required operator approval"

        await check("ask_interception_rule_waits_for_approval", approval_rule)

        async def initial_planning():
            class PlanningPool:
                calls = 0

                async def complete(self, *args, **kwargs):
                    self.calls += 1
                    yield Chunk(delta_text="[]")

            pool = PlanningPool()
            graph = ExplorationGraph(exploration_id="local-audit", goals=[{"text": "local test goal"}])
            await PlannerAgent(pool=pool, registry=ToolRegistry(), graph=graph).run()
            assert pool.calls > 0, "Planner made zero model calls for a fresh exploration with a goal"

        await check("planner_bootstraps_a_fresh_exploration", initial_planning)

        async def persisted_intents():
            graph = ExplorationGraph(
                exploration_id="local-audit",
                intents=[
                    {
                        "id": 1,
                        "kind": "intent",
                        "state": "pending",
                        "text": "local test intent",
                    }
                ],
            )
            assert len(graph.pending_intents()) == 1, "Persisted intent uses state; planner reads status"

        await check("planner_recognizes_database_intent_state", persisted_intents)

        async def traffic_case(case):
            with tempfile.TemporaryDirectory(dir=temp_dir) as traffic_dir:
                store = TrafficStore(traffic_dir)
                try:
                    await store.open()
                    entry = TrafficEntry(
                        id="audit-exchange",
                        host="audit.invalid",
                        url="https://audit.invalid/test",
                        method="GET",
                        status=200,
                        content_type="text/plain",
                        req_header="",
                        resp_header="",
                        req_body=b"",
                        resp_body=b"needle",
                    )
                    await store.record(entry)
                    if case == "roundtrip":
                        saved = await store.get(entry.id)
                        assert saved["resp_body"] == "needle"
                    elif case == "fulltext":
                        matches = await store.search(body_text="needle")
                        assert [row["id"] for row in matches] == [entry.id], f"Full-text results: {matches}"
                    else:
                        assert await store.delete_host(entry.host) == 1
                        assert await store.get(entry.id) is None
                finally:
                    await store.close()

        for case in ("roundtrip", "fulltext", "delete"):
            await check(f"sqlite_traffic_{case}", lambda case=case: traffic_case(case))

    result["passed"] = sum(row["status"] == "passed" for row in result["checks"])
    result["failed"] = sum(row["status"] == "failed" for row in result["checks"])
    return result


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--probe-dsn", required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    result = asyncio.run(run(args.probe_dsn))
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(result, indent=2, default=str) + "\n")
    for check in result["checks"]:
        print(f"{check['status'].upper()}: {check['name']}: {check.get('error', '')}")
    print(f"{result['passed']} passed; {result['failed']} failed. Evidence: {args.output}")
    return int(result["failed"] > 0)


if __name__ == "__main__":
    raise SystemExit(main())
