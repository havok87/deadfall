from __future__ import annotations

import logging
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from fastapi.staticfiles import StaticFiles

from deadfall.config.config import base_dir

log = logging.getLogger("deadfall.server")


@asynccontextmanager
async def _lifespan(app: FastAPI) -> AsyncIterator[None]:
    from contextlib import AsyncExitStack

    from deadfall.config.config import postgres_dsn
    from deadfall.db.bootstrap import ensure_defaults
    from deadfall.db.connection import close_pool, init_pool, pool
    from deadfall.db.schema import ensure_schema
    from deadfall.enrich.engine import EnrichEngine
    from deadfall.intercept.engine import Interceptor, set_interceptor
    from deadfall.llmpool.pool import LLMPool
    from deadfall.notify.notifier import Notifier
    from deadfall.server.broadcast import manager
    from deadfall.server.auth import initialize_auth
    from deadfall.server.engine import TaskEngine, set_engine
    from deadfall.server.routes_conversations import set_llm_pool
    from deadfall.server.routes_traffic import set_traffic_store
    from deadfall.server.scheduler import Scheduler
    from deadfall.traffic.proxy import TrafficRecorder
    from deadfall.traffic.store import TrafficStore

    async with AsyncExitStack() as stack:
        try:
            pool()
        except RuntimeError:
            await init_pool(app.state.dsn or postgres_dsn()[0])
            stack.push_async_callback(close_pool)
            await ensure_schema()
        await ensure_defaults()
        from deadfall.egress import load_profile, reporter
        import asyncio

        await load_profile()
        noise_reporter = asyncio.create_task(reporter())

        async def stop_noise_reporter():
            noise_reporter.cancel()
            await asyncio.gather(noise_reporter, return_exceptions=True)

        stack.push_async_callback(stop_noise_reporter)
        from deadfall.observability.otel import init_otel, shutdown_otel

        if init_otel():
            stack.callback(shutdown_otel)
        from deadfall.db.activity_outbox import configure_spool, replay_outbox

        configure_spool(app.state.data_dir)
        try:
            await replay_outbox()
        except Exception:
            log.warning("activity_outbox startup replay skipped", exc_info=True)

        async def _outbox_replayer():
            while True:
                await asyncio.sleep(15)
                try:
                    await replay_outbox()
                except Exception:
                    log.debug("activity_outbox periodic replay failed", exc_info=True)

        outbox_task = asyncio.create_task(_outbox_replayer(), name="activity-outbox-replay")

        async def stop_outbox_replayer():
            outbox_task.cancel()
            await asyncio.gather(outbox_task, return_exceptions=True)

        stack.push_async_callback(stop_outbox_replayer)
        from deadfall.server.task_file_operations import recover as recover_task_files

        await recover_task_files(app.state.data_dir)
        from deadfall.server.routes_side_questions import recover as recover_side_questions

        await recover_side_questions()
        await initialize_auth(app)
        from deadfall.server import logsink

        logsink.install()
        stack.push_async_callback(logsink.close)
        from deadfall.server import routes_archives

        await routes_archives.start(app.state.data_dir)
        stack.push_async_callback(routes_archives.close)
        app.state.broadcast = manager

        store = TrafficStore(app.state.data_dir)
        await store.open()
        app.state.traffic_store = store
        set_traffic_store(store)
        stack.callback(set_traffic_store, None)
        stack.push_async_callback(store.close)

        proxy = TrafficRecorder(listen_addr=app.state.proxy_addr, store=store, data_dir=app.state.data_dir)
        from deadfall.db.settings import get_setting

        proxy.capture_enabled = await get_setting("traffic_capture", True)
        app.state.proxy = proxy
        if app.state.proxy_addr:
            await proxy.start()
            stack.push_async_callback(proxy.stop)
        from deadfall.agent.egress import configure

        configure(app.state.proxy_addr, proxy.ca_cert)
        stack.callback(configure)

        import os

        socks5_listen = (os.environ.get("DEADFALL_SOCKS5_LISTEN") or "").strip()
        if socks5_listen:
            from deadfall.traffic.raw_capture import Socks5CaptureServer

            socks_srv = Socks5CaptureServer(socks5_listen, store)
            await socks_srv.start()
            stack.push_async_callback(socks_srv.stop)

        tproxy_listen = (os.environ.get("DEADFALL_TRANSPARENT_TCP_LISTEN") or "").strip()
        if tproxy_listen:
            from deadfall.traffic.raw_capture import TransparentTcpCaptureServer

            tproxy_srv = TransparentTcpCaptureServer(tproxy_listen, store)
            await tproxy_srv.start()
            stack.push_async_callback(tproxy_srv.stop)

        enrich = EnrichEngine(proxy_addr=app.state.proxy_addr)
        app.state.enrich = enrich
        await enrich.start()
        stack.push_async_callback(enrich.stop)

        llm_pool = LLMPool()
        await llm_pool.reload_from_db()
        app.state.llm_pool = llm_pool
        set_llm_pool(llm_pool)
        stack.callback(set_llm_pool, None)
        stack.push_async_callback(llm_pool.close)

        interceptor = Interceptor()
        await interceptor.load_rules_from_db()
        from deadfall.server.routes_side_questions import close as close_side_questions

        stack.push_async_callback(close_side_questions)
        app.state.interceptor = interceptor
        set_interceptor(interceptor)
        stack.callback(set_interceptor, None)

        from deadfall.server.conversation_runtime import ConversationRuntime, set_runtime

        conversations = ConversationRuntime(llm_pool, app.state.data_dir, app.state.skill_dir)
        app.state.conversations = conversations
        set_runtime(conversations)
        stack.callback(set_runtime, None)
        stack.push_async_callback(conversations.close)

        notifier = Notifier()
        app.state.notifier = notifier
        await notifier.start()
        stack.push_async_callback(notifier.stop)

        from deadfall.chatbridge.service import ChatBridgeService, set_bridge

        chat_bridge = ChatBridgeService()
        app.state.chat_bridge = chat_bridge
        set_bridge(chat_bridge)
        stack.callback(set_bridge, None)
        await chat_bridge.start()
        stack.push_async_callback(chat_bridge.stop)

        from deadfall.browser.manager import get_browser_manager

        stack.push_async_callback(get_browser_manager().stop_session)

        engine = TaskEngine(pool=llm_pool, skill_dir=app.state.skill_dir, interceptor=interceptor)
        engine.data_dir = app.state.data_dir
        engine.proxy_addr = app.state.proxy_addr
        app.state.engine = engine
        set_engine(engine)
        stack.callback(set_engine, None)
        await engine.start()
        stack.push_async_callback(engine.shutdown)

        scheduler = Scheduler()
        app.state.scheduler = scheduler
        await scheduler.start()
        stack.push_async_callback(scheduler.stop)
        yield


def create_app(
    *,
    data_dir: str = "",
    proxy_addr: str = "",
    skill_dir: str = "",
    dsn: str | None = None,
) -> FastAPI:
    app = FastAPI(title="DEADFALL", lifespan=_lifespan)
    from asyncpg import IntegrityConstraintViolationError
    from fastapi.exceptions import RequestValidationError
    from fastapi.responses import JSONResponse
    from starlette.exceptions import HTTPException

    @app.exception_handler(HTTPException)
    async def http_error(request, exc):
        return JSONResponse(
            {"error": str(exc.detail), "detail": exc.detail}, status_code=exc.status_code, headers=exc.headers
        )

    @app.exception_handler(RequestValidationError)
    async def validation_error(request, exc):
        return JSONResponse({"error": str(exc)}, status_code=400)

    @app.exception_handler(ValueError)
    async def bad_value(request, exc):
        return JSONResponse({"error": str(exc)}, status_code=400)

    @app.exception_handler(IntegrityConstraintViolationError)
    async def constraint_error(request, exc):
        return JSONResponse({"error": "invalid reference, duplicate value, or invalid record"}, status_code=400)

    app.state.dsn = dsn
    app.state.data_dir = data_dir or str(base_dir() / "data")
    app.state.proxy_addr = proxy_addr
    app.state.skill_dir = skill_dir

    from starlette.middleware.gzip import GZipMiddleware
    from deadfall.server.security_headers import SecurityHeadersMiddleware

    app.add_middleware(GZipMiddleware, minimum_size=1024)
    app.add_middleware(SecurityHeadersMiddleware)
    app.add_middleware(
        CORSMiddleware,
        allow_origins=["*"],
        allow_credentials=True,
        allow_methods=["*"],
        allow_headers=["*"],
    )

    from deadfall.server.auth import router as auth_router
    from deadfall.server.routes_agents import router as agents_router
    from deadfall.server.sync_scopesentry import router as sync_router
    from deadfall.server.routes_archives import router as archives_router
    from deadfall.server.routes_finding_traffic import router as finding_traffic_router
    from deadfall.server.routes_assets import router as assets_router
    from deadfall.server.routes_browser import router as browser_router
    from deadfall.server.routes_chat_bridge import router as chat_bridge_router
    from deadfall.server.routes_companies import router as companies_router
    from deadfall.server.routes_conversations import router as conversations_router
    from deadfall.server.routes_explorations import router as explorations_router
    from deadfall.server.routes_handoff import router as handoff_router
    from deadfall.server.routes_intercept import router as intercept_router
    from deadfall.server.routes_llm import router as llm_router
    from deadfall.server.routes_misc import router as misc_router, public_router
    from deadfall.server.routes_sandbox import router as sandbox_router
    from deadfall.server.routes_side_questions import router as side_questions_router
    from deadfall.server.routes_notifications import router as notifications_router
    from deadfall.server.routes_skills import router as skills_router
    from deadfall.server.routes_tasks import router as tasks_router
    from deadfall.server.routes_task_skills import router as task_skills_router
    from deadfall.server.routes_task_workflows import router as task_workflows_router
    from deadfall.server.routes_tools import router as tools_router
    from deadfall.server.routes_traffic import router as traffic_router
    from deadfall.server.routes_workspace import router as workspace_router

    app.include_router(auth_router)
    from deadfall.server.routes_target_gate import router as target_router
    app.include_router(target_router)
    app.include_router(archives_router)
    app.include_router(sync_router)
    app.include_router(finding_traffic_router)
    app.include_router(task_workflows_router)
    app.include_router(tasks_router, prefix="/api")
    app.include_router(task_skills_router)
    app.include_router(assets_router, prefix="/api")
    app.include_router(browser_router)
    app.include_router(chat_bridge_router)
    app.include_router(companies_router)
    app.include_router(explorations_router)
    app.include_router(handoff_router)
    app.include_router(llm_router)
    app.include_router(agents_router)
    app.include_router(tools_router)
    app.include_router(intercept_router)
    app.include_router(traffic_router)
    app.include_router(notifications_router)
    app.include_router(sandbox_router)
    app.include_router(conversations_router)
    app.include_router(side_questions_router)
    app.include_router(skills_router)
    app.include_router(workspace_router)
    app.include_router(misc_router)
    app.include_router(public_router)

    static_dir: Path = base_dir() / "web" / "out"
    if not static_dir.is_dir():
        static_dir = Path(__file__).resolve().parents[1] / "bundled" / "web"
    if static_dir.is_dir():
        app.mount("/", StaticFiles(directory=str(static_dir), html=True), name="static")

    return app
