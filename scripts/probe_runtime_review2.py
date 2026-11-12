#!/usr/bin/env python3
"""Second parity review: real integration checks with local model/tool doubles.

Requires a disposable PostgreSQL database initialized with deadfall/db/schema.sql.
Does not invoke live models, shell tools, target requests, or notifications.
Run outside pytest, whose conftest replaces core dependencies with mocks.
"""

from __future__ import annotations

import argparse
import asyncio
import importlib
import inspect
import json
import sqlite3
import sys
import tempfile
import warnings
from importlib.metadata import version
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))


async def approval_child(dsn: str) -> dict:
    """Isolate the guard's cross-thread loop use from other database probes."""
    from deadfall.agent.session import AgentSession
    from deadfall.agent.tools import Tool, ToolRegistry
    from deadfall.db.connection import init_pool
    from deadfall.guard.guard import Guard
    from deadfall.intercept.engine import Interceptor

    db = await init_pool(dsn, min_size=1, max_size=1)
    called = []
    interceptor = Interceptor()
    interceptor.load_rules(
        [
            {
                "match_type": "string",
                "pattern": "local_probe",
                "action": "ask",
                "timeout_seconds": 1,
            }
        ]
    )

    async def harmless(params):
        called.append(params)
        return "local callback only"

    registry = ToolRegistry()
    registry.register(Tool("bash", "Local callback", {}, harmless))
    try:
        session = AgentSession(pool=None, registry=registry, hooks=Guard(interceptor).hooks())
        await session._execute_tools(
            [
                {
                    "id": "call",
                    "name": "bash",
                    "input": {"command": "local_probe"},
                }
            ]
        )
        return {"completed": True, "callback_executed": bool(called)}
    except Exception as exc:
        return {
            "completed": False,
            "error_type": type(exc).__name__,
            "error": str(exc),
            "callback_executed": bool(called),
        }
    finally:
        db.terminate()


async def run(dsn: str) -> dict:
    import httpx

    from deadfall.agent.coldgraph import load_graph, save_graph
    from deadfall.agent.planner import ExplorationGraph, PlannerAgent
    from deadfall.agent.session import AgentSession
    from deadfall.agent.tools import Tool, ToolRegistry, build_default_registry
    from deadfall.agent.worker import WorkerAgent
    from deadfall.db.connection import close_pool, init_pool
    from deadfall.llmpool.pool import LLMPool, LLMProfile, ProviderKind
    from deadfall.llmpool.provider import AnthropicProvider, Chunk, OpenAIProvider
    from deadfall.llmpool.retry import ConnectionError_, RetryPolicy
    from deadfall.server import auth, engine, routes_traffic, routes_workspace
    from deadfall.server.app import create_app
    from deadfall.traffic.proxy import TrafficEntry
    from deadfall.traffic.store import _SCHEMA, TrafficStore

    result = {
        "checks": [],
        "environment": {
            "python": sys.version,
            "packages": {
                name: version(name)
                for name in ("fastapi", "httpx", "httpx2", "asyncpg", "aiosqlite", "anthropic", "openai", "aiofiles")
            },
        },
        "notes": [
            "Only use a disposable database. These probes create local fixture records.",
            "Lifespan checks initialize PostgreSQL as the CLI does and disable the capture proxy.",
            "HTTP integration checks override authentication except the setup-token check.",
            "Provider HTTP responses are in-memory SDK transports. Tools are harmless callbacks.",
            "Pass/fail totals are not directly comparable to the first review: checks were expanded and corrected.",
            "Fresh and legacy SQLite schemas are tested separately.",
        ],
    }

    async def check(name, callback):
        try:
            detail = callback()
            if inspect.isawaitable(detail):
                detail = await detail
            row = {"name": name, "status": "passed", "detail": detail}
        except Exception as exc:
            row = {
                "name": name,
                "status": "failed",
                "error_type": type(exc).__name__,
                "error": str(exc),
            }
        result["checks"].append(row)
        print(f"{row['status'].upper()}: {name}: {row.get('error', '')}", flush=True)

    def imports():
        paths = sorted((ROOT / "deadfall").rglob("*.py"))
        for path in paths:
            module = ".".join(path.relative_to(ROOT).with_suffix("").parts).removesuffix(".__init__")
            importlib.import_module(module)
        return {"source_files": len(paths)}

    await check("all_production_modules_import", imports)
    db = await init_pool(dsn)
    with tempfile.TemporaryDirectory(prefix="deadfall-review2-") as temp:
        app = create_app(data_dir=temp, proxy_addr="", skill_dir=temp)
        app.dependency_overrides[auth.require_auth] = lambda: {"sub": "local-audit"}

        from deadfall.db.llm import create_llm_profile

        profile = await create_llm_profile(
            name="local-review2",
            format="openai",
            model="local-review2",
            api_key="dummy-never-sent",
            base_url="http://127.0.0.1:1",
        )
        await check("llm_profile_helper_accepts_schema", lambda: {"id": profile["id"]})

        async def lifespan():
            async with app.router.lifespan_context(app):
                await check("lifespan_enters", lambda: True)

                def task_engine_identity():
                    route_engine = engine.get_engine()
                    assert route_engine is app.state.engine, (
                        "Task routes use a different engine; "
                        f"route dispatcher={route_engine._dispatcher_handle}, "
                        f"route pool={route_engine._pool}"
                    )

                await check("task_routes_use_started_engine", task_engine_identity)

                def configured_profiles_loaded():
                    assert app.state.llm_pool._profiles, (
                        "Persisted profile exists but application LLMPool has zero profiles"
                    )

                await check("lifespan_loads_persisted_llm_profiles", configured_profiles_loaded)

                def traffic_open():
                    assert app.state.traffic_store._db is not None, "TrafficStore.open was not called"

                await check("lifespan_opens_traffic_database", traffic_open)
                await check(
                    "lifespan_binds_traffic_routes",
                    lambda: routes_traffic._get_store() is app.state.traffic_store,
                )

        await check("real_lifespan_start_and_stop", lifespan)
        with warnings.catch_warnings(record=True) as caught:
            schema = app.openapi()
        result["actual_openapi"] = {
            "contracts": sorted(
                f"{method.upper()} {path}"
                for path, methods in schema["paths"].items()
                for method in methods
                if method.upper() in {"GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"}
            ),
            "warnings": [str(w.message) for w in caught],
        }

        fixture = {}
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app),
            base_url="http://local-audit",
        ) as client:

            async def get_ok(path):
                response = await client.get(path)
                assert response.status_code == 200, f"HTTP {response.status_code}: {response.text[:160]}"
                return {"status_code": response.status_code}

            for path in (
                "/api/health",
                "/api/tasks",
                "/api/task-categories",
                "/api/assets",
                "/api/companies",
                "/tasks",
                "/assets",
                "/api/agents",
                "/api/conversations",
                "/api/stats",
                "/api/traffic",
            ):
                await check(f"GET {path}", lambda path=path: get_ok(path))

            async def create_task():
                response = await client.post(
                    "/tasks",
                    json={
                        "name": "local review2 task",
                        "goal": "Verify local fixture without running agents",
                        "timeout_seconds": 30,
                    },
                )
                assert response.status_code == 201, f"HTTP {response.status_code}: {response.text[:160]}"
                fixture.update(response.json())
                assert fixture["exploration_id"]
                return {"id": fixture["id"], "exploration_id": fixture["exploration_id"]}

            await check("root_task_route_creates_task_and_exploration", create_task)

            async def task_graph_initialized():
                kinds = await db.fetch(
                    "SELECT kind FROM exploration_nodes WHERE exploration_id=$1",
                    fixture["exploration_id"],
                )
                assert kinds, "Task created with an entirely empty exploration graph"

            await check("new_task_has_initial_graph", task_graph_initialized)

            async def atomic_creation():
                before = await db.fetchval("SELECT count(*) FROM explorations")
                failure = ""
                try:
                    await client.post("/tasks", json={"name": "invalid-category", "category_id": 9223372036854775807})
                except Exception as exc:
                    failure = type(exc).__name__
                after = await db.fetchval("SELECT count(*) FROM explorations")
                assert after == before, f"{failure} leaves {after - before} orphan exploration"

            await check("failed_task_creation_rolls_back_exploration", atomic_creation)

            async def create_profile_http():
                response = await client.post(
                    "/api/llm/profiles",
                    json={
                        "name": "http-local-review2",
                        "provider": "openai",
                        "model": "audit",
                    },
                )
                assert response.status_code == 201, f"HTTP {response.status_code}"

            await check("llm_profile_http_creation", create_profile_http)

            async def task_start():
                response = await client.post(f"/tasks/{fixture['id']}/start")
                assert response.status_code == 200
                route_engine = engine.get_engine()
                assert route_engine._dispatcher_handle is not None, (
                    f"Start returns 200 but dispatcher is None and queue size={route_engine.queued_count}"
                )

            await check("task_start_is_consumed_by_dispatcher", task_start)

            async def setup_token_required():
                original_base = auth.base_dir
                auth.base_dir = lambda: Path(temp)
                try:
                    response = await client.post("/api/auth/init", json={"password": "local-fixture-password"})
                    # Do not include the generated JWT or password hash in evidence.
                    assert response.status_code in (400, 401, 403, 422), (
                        f"Initialization without setup_token returned HTTP {response.status_code}"
                    )
                finally:
                    auth.base_dir = original_base
                    auth._private_key = auth._public_key = None
                    await db.execute("DELETE FROM settings WHERE key='password_hash'")

            await check("first_password_claim_requires_setup_token", setup_token_required)

        eid = fixture["exploration_id"]
        goal_text = "unique local goal: validate fixture persistence"
        await db.execute(
            "INSERT INTO exploration_nodes(exploration_id,kind,state,payload) VALUES($1,'goal','open',$2::jsonb)",
            eid,
            json.dumps({"text": goal_text}),
        )
        await db.execute(
            "INSERT INTO exploration_nodes(exploration_id,kind,state,payload) VALUES($1,'intent','open',$2::jsonb)",
            eid,
            json.dumps({"text": "local existing intent"}),
        )
        graph = await load_graph(eid)

        async def persisted_intents():
            assert len(graph.pending_intents()) == 1, (
                f"Database intent state={graph.intents[0]['state']!r}; planner selects zero intents"
            )

        await check("planner_recognizes_real_database_intent_state", persisted_intents)

        class CapturingPool:
            def __init__(self, text="[]"):
                self.text, self.messages = text, []

            async def complete(self, messages, **kwargs):
                self.messages.extend(messages)
                yield Chunk(delta_text=self.text)

        async def bootstrap_payload():
            capture = CapturingPool()
            planner = PlannerAgent(pool=capture, registry=ToolRegistry(), graph=graph)
            await planner._bootstrap_intents()
            assert goal_text in json.dumps(capture.messages), (
                f"Persisted goal omitted from planner request: {capture.messages}"
            )

        await check("planner_receives_persisted_goal_text", bootstrap_payload)
        await check(
            "worker_prompt_loads_against_schema",
            lambda: PlannerAgent(pool=None, registry=ToolRegistry(), graph=graph)._build_worker_prompt(),
        )

        async def new_intent_persists():
            capture = CapturingPool('[{"id":"generated-local-intent","description":"local step","state":"pending"}]')
            planner = PlannerAgent(pool=capture, registry=ToolRegistry(), graph=graph)
            generated = await planner._bootstrap_intents()
            before = await db.fetchval(
                "SELECT count(*) FROM exploration_nodes WHERE exploration_id=$1 AND kind='intent'", eid
            )
            await save_graph(ExplorationGraph(exploration_id=str(eid), intents=generated))
            after = await db.fetchval(
                "SELECT count(*) FROM exploration_nodes WHERE exploration_id=$1 AND kind='intent'", eid
            )
            assert after == before + len(generated), f"Generated {len(generated)} intent; persisted {after - before}"

        await check("model_generated_intent_is_persisted", new_intent_persists)
        await check(
            "new_fact_is_persisted",
            lambda: save_graph(
                ExplorationGraph(
                    exploration_id=str(eid),
                    facts=[{"_new": True, "text": "local fact"}],
                )
            ),
        )

        async def recording_tool():
            registry = build_default_registry(exploration_id=str(eid))
            return await registry.get("insert_finding").execute(
                {
                    "vulnclass": "local-audit",
                    "title": "Local fixture",
                    "evidence": "local-only",
                }
            )

        await check("finding_tool_calls_updated_recorder", recording_tool)
        from deadfall.agent.finding_recorder import record_finding

        await check(
            "finding_recorder_direct_call",
            lambda: record_finding(fixture["id"], "local-audit-direct", "Local direct", "fixture"),
        )
        from deadfall.db.assets import create_asset

        await check(
            "asset_helper_default_extra",
            lambda: create_asset(type="root_domain", domain="local-audit.invalid"),
        )

        def workspace_boundary():
            from fastapi import HTTPException

            original = routes_workspace.base_dir
            routes_workspace.base_dir = lambda: Path(temp)
            try:
                try:
                    routes_workspace._resolve("../workspace-other/probe")
                except HTTPException:
                    return "Sibling path rejected"
                raise AssertionError("Sibling path accepted")
            finally:
                routes_workspace.base_dir = original

        await check("workspace_rejects_sibling_path", workspace_boundary)

        async def sdk_stream(kind):
            captured = {}
            if kind == "anthropic":
                import anthropic
                import httpx2

                events = [
                    (
                        "message_start",
                        {
                            "type": "message_start",
                            "message": {
                                "id": "msg_local",
                                "type": "message",
                                "role": "assistant",
                                "model": "audit",
                                "content": [],
                                "stop_reason": None,
                                "stop_sequence": None,
                                "usage": {"input_tokens": 1, "output_tokens": 0},
                            },
                        },
                    ),
                    (
                        "content_block_start",
                        {"type": "content_block_start", "index": 0, "content_block": {"type": "text", "text": ""}},
                    ),
                    (
                        "content_block_delta",
                        {
                            "type": "content_block_delta",
                            "index": 0,
                            "delta": {"type": "text_delta", "text": "local result"},
                        },
                    ),
                    ("content_block_stop", {"type": "content_block_stop", "index": 0}),
                    (
                        "message_delta",
                        {
                            "type": "message_delta",
                            "delta": {"stop_reason": "end_turn", "stop_sequence": None},
                            "usage": {"output_tokens": 2},
                        },
                    ),
                    ("message_stop", {"type": "message_stop"}),
                ]
                sse = "".join(f"event: {name}\ndata: {json.dumps(data)}\n\n" for name, data in events)

                def capture(request):
                    captured.update(json.loads(request.content))
                    return httpx2.Response(200, headers={"content-type": "text/event-stream"}, text=sse)

                provider = AnthropicProvider(api_key="local-dummy")
                await provider.close()
                provider._client = anthropic.AsyncAnthropic(
                    api_key="local-dummy",
                    http_client=httpx2.AsyncClient(transport=httpx2.MockTransport(capture)),
                    max_retries=0,
                )
                messages = [{"role": "user", "content": "local fixture"}]
            else:
                import openai

                def capture(request):
                    captured.update(json.loads(request.content))
                    return httpx.Response(
                        200,
                        headers={"content-type": "text/event-stream"},
                        text=(
                            'data: {"id":"x","object":"chat.completion.chunk","created":0,"model":"audit",'
                            '"choices":[{"index":0,"delta":{"content":"local result"},"finish_reason":"stop"}]}\n\n'
                            "data: [DONE]\n\n"
                        ),
                    )

                provider = OpenAIProvider(api_key="local-dummy")
                await provider.close()
                provider._client = openai.AsyncOpenAI(
                    api_key="local-dummy",
                    max_retries=0,
                    http_client=httpx.AsyncClient(transport=httpx.MockTransport(capture)),
                )
                messages = [
                    {
                        "role": "assistant",
                        "content": [{"type": "tool_use", "id": "call-1", "name": "probe", "input": {}}],
                    },
                    {"role": "user", "content": [{"type": "tool_result", "tool_use_id": "call-1", "content": "ok"}]},
                ]
            try:
                chunks = [c async for c in provider.complete(messages, model="audit")]
                assert "".join(c.delta_text for c in chunks) == "local result"
                if kind == "openai":
                    sent = captured["messages"]
                    assert sent[0]["tool_calls"] and sent[1]["role"] == "tool"
                return "Real SDK completed a local SSE response"
            finally:
                await provider.close()

        for kind in ("anthropic", "openai"):
            await check(f"{kind}_sdk_local_stream", lambda kind=kind: sdk_stream(kind))

        async def inline_arguments(streaming):
            class InlinePool:
                async def complete(self, *args, **kwargs):
                    yield Chunk(tool_name="probe", tool_use_id="call-1", tool_input_json='{"value":7}')

            called = []

            async def callback(params):
                called.append(params)
                return "local"

            registry = ToolRegistry()
            registry.register(Tool("probe", "Local callback", {}, callback))
            session = AgentSession(pool=InlinePool(), registry=registry, max_turns=1)
            if streaming:
                async for _ in session.run_stream("local"):
                    pass
            else:
                await session.run("local")
            assert called == [{"value": 7}], f"Tool arguments received: {called}"

        await check("session_run_preserves_inline_arguments", lambda: inline_arguments(False))
        await check("session_run_stream_preserves_inline_arguments", lambda: inline_arguments(True))

        def local_pool(provider):
            llm = LLMPool()
            llm.add(
                LLMProfile(
                    name="audit",
                    kind=ProviderKind.OPENAI,
                    model="audit",
                    retry_policy=RetryPolicy(interval_connect=0, interval_empty=0, interval_stream=0),
                )
            )
            llm._providers["audit"] = provider
            return llm

        async def retry_failure(custom):
            attempts = 0

            class Once:
                async def complete(self, *args, **kwargs):
                    nonlocal attempts
                    attempts += 1
                    if attempts == 1:
                        raise (ConnectionError_ if custom else ConnectionError)("local pre-output failure")
                    yield Chunk(delta_text="recovered")

            chunks = [c async for c in local_pool(Once()).complete([])]
            assert attempts == 2 and chunks[0].delta_text == "recovered"

        await check("pool_retries_custom_connect_error", lambda: retry_failure(True))
        await check("pool_retries_builtin_connect_error", lambda: retry_failure(False))

        async def first_chunk_before_completion():
            released = asyncio.Event()
            produced = asyncio.Event()

            class GatedProvider:
                async def complete(self, *args, **kwargs):
                    produced.set()
                    yield Chunk(delta_text="first")
                    await released.wait()
                    yield Chunk(delta_text="last")

            stream = local_pool(GatedProvider()).complete([])
            first = asyncio.create_task(anext(stream))
            try:
                await produced.wait()
                await asyncio.sleep(0)
                assert first.done(), "Provider yielded first chunk, but LLMPool waits for stream completion"
            finally:
                released.set()
                await first
                await stream.aclose()

        await check("pool_forwards_first_chunk_before_completion", first_chunk_before_completion)

        async def workers_honor_guard():
            from deadfall.guard.guard import Guard
            from deadfall.intercept.engine import Interceptor

            interceptor = Interceptor()
            interceptor.load_rules([{"match_type": "string", "pattern": "local_probe", "action": "deny"}])
            guard = Guard(interceptor)
            called = []

            async def callback(params):
                called.append(params)
                return "local callback only"

            class ToolPool:
                async def complete(self, *args, **kwargs):
                    yield Chunk(tool_name="bash", tool_use_id="local-call")
                    yield Chunk(tool_input_json='{"command":"local_probe"}')

            registry = ToolRegistry()
            registry.register(Tool("bash", "Harmless callback", {}, callback))
            guarded = AgentSession(pool=ToolPool(), registry=registry, max_turns=1, hooks=guard.hooks())
            await guarded.run("local")
            assert not called, "Control: directly guarded session failed to deny"
            worker = WorkerAgent(pool=ToolPool(), registry=registry, exploration_id=str(eid), max_turns=1)
            await worker.execute_intent({"id": "local-intent"}, "local")
            assert not called, "Worker executed callback denied by task guard; worker has no hooks parameter"

        await check("worker_path_preserves_task_guard", workers_honor_guard)

        async def approval_works():
            process = await asyncio.create_subprocess_exec(
                sys.executable,
                str(Path(__file__).resolve()),
                "--approval-child",
                "--probe-dsn",
                dsn,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
            )
            try:
                stdout, stderr = await asyncio.wait_for(process.communicate(), 8)
            except TimeoutError:
                process.kill()
                await process.communicate()
                raise AssertionError("Approval path did not finish within 8 seconds")
            data = json.loads(stdout)
            result["approval_child"] = data
            assert data["completed"], f"{data['error_type']}: {data['error']}"
            assert not data["callback_executed"]
            return {"completed": True}

        await check("ask_rule_works_with_real_database_loop", approval_works)

        async def sqlite_case(legacy, delete):
            with tempfile.TemporaryDirectory(dir=temp) as directory:
                if legacy:
                    # Original Python port schema, before the FTS definition change.
                    schema = _SCHEMA.replace(
                        "id, url, req_body, resp_body\n",
                        "id, url, req_body, resp_body,\n    content='', content_rowid=''\n",
                    )
                    with sqlite3.connect(str(Path(directory) / "traffic.db")) as conn:
                        conn.executescript(schema)
                store = TrafficStore(directory)
                await store.open()
                try:
                    entry = TrafficEntry(
                        id="local-exchange",
                        host="audit.invalid",
                        url="https://audit.invalid/test",
                        method="GET",
                        status=200,
                        content_type="text/plain",
                        req_header="",
                        resp_header="",
                        req_body=b"",
                        resp_body=b"uniqueneedle",
                    )
                    await store.record(entry)
                    if delete:
                        assert await store.delete_host(entry.host) == 1
                        assert await store.get(entry.id) is None
                    else:
                        rows = await store.search(body_text="uniqueneedle")
                        assert [r["id"] for r in rows] == [entry.id], f"FTS results: {rows}"
                finally:
                    await store.close()

        for legacy in (False, True):
            for delete in (False, True):
                await check(
                    f"sqlite_{'legacy' if legacy else 'fresh'}_{'delete' if delete else 'search'}",
                    lambda legacy=legacy, delete=delete: sqlite_case(legacy, delete),
                )

    await close_pool()
    result["passed"] = sum(c["status"] == "passed" for c in result["checks"])
    result["failed"] = sum(c["status"] == "failed" for c in result["checks"])
    return result


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--probe-dsn", required=True)
    parser.add_argument("--output", type=Path)
    parser.add_argument("--approval-child", action="store_true")
    args = parser.parse_args()
    if args.approval_child:
        print(json.dumps(asyncio.run(approval_child(args.probe_dsn))))
        return 0
    if args.output is None:
        parser.error("--output is required unless --approval-child")
    result = asyncio.run(run(args.probe_dsn))
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(result, indent=2, default=str) + "\n")
    print(f"{result['passed']} passed; {result['failed']} failed. Evidence: {args.output}")
    return int(result["failed"] > 0)


if __name__ == "__main__":
    raise SystemExit(main())
