from __future__ import annotations

import asyncio
import json
import os
import re
import uuid
from datetime import datetime

from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.encoders import jsonable_encoder
from fastapi.responses import JSONResponse, StreamingResponse

from deadfall.agent.run_context import scope
from deadfall.db.connection import pool
from deadfall.db.records import decoded, get, insert
from deadfall.server.auth import require_auth
from deadfall.server.conversation_runtime import get_runtime, Run
from deadfall.sidequestion.context import ContextBuilder, INSTRUCTION, context_overflow
from deadfall.sidequestion.snapshots import model_info, session_key

router = APIRouter(prefix="/api", tags=["side questions"], dependencies=[Depends(require_auth)])
_runs: dict[str, Run] = {}
_admission = asyncio.Lock()
_instruction = INSTRUCTION


def _object(value):
    return json.loads(value) if isinstance(value, str) else value or {}


def exchange(row):
    if row is None:
        return None
    data = decoded(row)
    data["client_request_id"] = data.pop("client_id", "")
    data["context"] = _object(data.pop("context_info", {}))
    for name in ("session_key", "generation"):
        data.pop(name, None)
    return data


async def context(request):
    params = request.path_params
    if params.get("conv_id"):
        ident = int(params["conv_id"])
        if not await get("conversations", ident):
            raise HTTPException(404, "conversation not found")
        refs = {"conversation_id": ident}
    else:
        task_id = int(params["task_id"])
        task = await get("tasks", task_id)
        if not task or task["deleted_at"]:
            raise HTTPException(404, "task not found")
        refs = {"task_id": task_id, "exploration_id": task["exploration_id"]}
        if params.get("iid"):
            intent_id = int(params["iid"])
            node = await get("exploration_nodes", intent_id)
            if not node or node["exploration_id"] != task["exploration_id"] or node["kind"] != "intent":
                raise HTTPException(404, "intent not found")
            refs["intent_id"] = intent_id
    key = session_key(refs)
    session = await get("side_question_sessions", key, key_column="session_key")
    return key, refs, session


async def side_profile(snapshot, connection=None):
    model = snapshot["model"]
    profile = next((p for p in get_runtime().pool._profiles if (p.id or 0) == model.get("profile_id")), None)
    if profile is None or model_info(profile)["identity"] != model.get("identity"):
        raise ValueError("the model profile was deleted or changed; run the main Agent first to refresh the context")
    if profile.id:
        row = await (connection or pool()).fetchrow("SELECT * FROM llm_profiles WHERE id=$1", profile.id)
        if not row:
            raise ValueError("the model profile was deleted; refresh the main context")
        for key in ("model", "base_url", "thinking_type", "reasoning_effort", "streaming", "max_tokens_field", "session_header_key", "user_agent"):
            if (row.get(key) or "" if key != "streaming" else row[key]) != getattr(profile, key, ""):
                raise ValueError("the model profile changed; refresh the main context")
        if row["format"] != profile.kind.value or (row["api_key"] or "") != profile.api_key:
            raise ValueError("the model profile changed; refresh the main context")
    return profile


@router.get("/conversations/{conv_id}/side-questions")
@router.get("/tasks/{task_id}/chat/side-questions")
@router.get("/tasks/{task_id}/intents/{iid}/side-questions")
async def history(request: Request, limit: int = 20, before: int = 0, cursor: int = 0):
    key, _, session = await context(request)
    if not session:
        return {"items": [], "current": None, "next_cursor": 0, "snapshot": None}
    limit = min(200, max(1, limit))
    rows = await pool().fetch(
        "SELECT * FROM side_question_requests WHERE session_key=$1 AND generation=$2 "
        "AND ($3::bigint=0 OR ordinal<$3) ORDER BY ordinal DESC LIMIT $4",
        key,
        session["generation"],
        before or cursor,
        limit + 1,
    )
    current = await pool().fetchrow(
        "SELECT * FROM side_question_requests WHERE session_key=$1 AND generation=$2 AND status='running'",
        key,
        session["generation"],
    )
    snapshot = _object(session["snapshot"])
    reason = ""
    try:
        await side_profile(snapshot)
    except (ValueError, KeyError) as exc:
        reason = str(exc)
    return {
        "items": [exchange(row) for row in rows[:limit]],
        "current": exchange(current),
        "next_cursor": rows[limit - 1]["ordinal"] if len(rows) > limit else 0,
        "snapshot": {
            "captured_at": snapshot.get("captured_at"),
            "model": snapshot.get("model"),
            "available": not reason,
            "reason": reason,
        },
    }


async def _respond(ident, question, snapshot, run, profile, refs, generation):
    text = ""
    usage = {"input_tokens": 0, "output_tokens": 0, "cache_read_tokens": 0, "cache_write_tokens": 0}
    status, error = "completed", ""
    info = {"phase": "preparing"}
    key = session_key(refs)

    async def watch_lifecycle():
        while True:
            await asyncio.sleep(0.25)
            if not await pool().fetchval(
                "SELECT id FROM side_question_requests WHERE id=$1 AND status='running'", ident
            ):
                run.task.cancel()
                return

    watcher = asyncio.create_task(watch_lifecycle())

    async def complete(messages, *, system=_instruction, max_tokens=8192, tools=None):
        async for chunk in get_runtime().pool.complete(
            messages,
            system=system,
            tools=tools,
            preferred=str(profile.id),
            strict_preferred=True,
            max_tokens=max_tokens,
        ):
            for name in usage:
                usage[name] += getattr(chunk, name, 0)
            yield chunk

    async def progress(details):
        nonlocal info
        info = dict(details)
        updated = await pool().fetchval(
            "UPDATE side_question_requests SET answer=$2,usage=$3::jsonb,context_info=$4::jsonb,sequence=sequence+1 "
            "WHERE id=$1 AND status='running' RETURNING id",
            ident,
            text,
            json.dumps(usage),
            json.dumps(info),
        )
        if not updated:
            raise asyncio.CancelledError
        run.changed.set()

    async def load_history(after):
        return await pool().fetch(
            "SELECT ordinal,question,answer,snapshot_at,status FROM side_question_requests WHERE session_key=$1 "
            "AND generation=$2 AND status='completed' AND ordinal>$3 "
            "AND ordinal<(SELECT ordinal FROM side_question_requests WHERE id=$4) ORDER BY ordinal LIMIT 20",
            key,
            generation,
            after,
            ident,
        )

    async def save_memory(memory):
        saved = await pool().fetchval(
            "UPDATE side_question_sessions s SET memory=$3::jsonb WHERE session_key=$1 AND generation=$2 "
            "AND EXISTS(SELECT 1 FROM side_question_requests r WHERE r.id=$4 AND r.session_key=s.session_key "
            "AND r.generation=s.generation AND r.status='running') RETURNING session_key",
            key,
            generation,
            json.dumps(memory),
            ident,
        )
        if not saved:
            raise asyncio.CancelledError

    try:
        async with asyncio.timeout(120):
            with scope(**refs, agent_key="sidequestion", session_id=f"sidequestion:{ident}"):
                session = await get("side_question_sessions", key, key_column="session_key")
                memory = _object(session["memory"]) if session else {}
                configured = os.getenv("DEADFALL_BTW_MAX_OUTPUT_TOKENS", "")
                output_tokens = int(configured) if configured.isdigit() and 256 <= int(configured) <= 32768 else 8192
                builder = ContextBuilder(
                    snapshot,
                    question,
                    memory,
                    complete=complete,
                    load=load_history,
                    save=save_memory,
                    progress=progress,
                    output_tokens=output_tokens,
                )
                await builder.load_history()
                previous_size = 0
                for attempt in range(2):
                    request = await builder.prepare(force=attempt > 0)
                    size = builder.info["estimated_input_tokens"]
                    if attempt and size >= previous_size:
                        raise ValueError(
                            "side question compression could not further reduce the context; retries stopped"
                        )
                    previous_size = size
                    await builder.progress("answering")
                    tool_use = False
                    finished = False
                    try:
                        async for chunk in complete(**request):
                            text += chunk.delta_text
                            tool_use |= bool(chunk.tool_name or chunk.tool_use_id or chunk.tool_input_json)
                            finished |= bool(chunk.finish_reason)
                            await progress(builder.info)
                        if not finished:
                            raise ValueError("model stream ended without a completion marker")
                    except Exception as exc:
                        if attempt or text or tool_use or not context_overflow(exc):
                            raise
                        builder.info["overflow_retried"] = True
                        await builder.progress("retrying")
                        continue
                    if not text.strip():
                        if not tool_use:
                            raise ValueError("model did not return an answer")
                        text = "Side questions cannot execute tool operations; please send operation requests in the main session."
                    break
    except asyncio.CancelledError:
        status, error = "cancelled", "answer stopped"
    except TimeoutError:
        status, error = "failed", "side-question answer exceeded 120 seconds and was stopped"
    except Exception as exc:
        status, error = "failed", str(exc)
    finally:
        watcher.cancel()
        await asyncio.gather(watcher, return_exceptions=True)
        await pool().execute(
            "UPDATE side_question_requests SET answer=$2,status=$3,error=$4,usage=$5::jsonb,context_info=$6::jsonb,"
            "sequence=sequence+1 WHERE id=$1 AND status='running'",
            ident,
            text,
            status,
            error,
            json.dumps(usage),
            json.dumps(info),
        )
        run.done = True
        run.changed.set()


@router.post("/conversations/{conv_id}/side-questions")
@router.post("/tasks/{task_id}/chat/side-questions")
@router.post("/tasks/{task_id}/intents/{iid}/side-questions")
async def ask(request: Request, body: dict):
    key, refs, _ = await context(request)
    question = str(body.get("question") or "").strip()
    client_id = body.get("client_request_id") or uuid.uuid4().hex
    if (
        not question
        or len(question) > 4000
        or not isinstance(client_id, str)
        or not re.fullmatch(r"[A-Za-z0-9_.:-]{1,128}", client_id)
    ):
        raise HTTPException(400, "question must be 1–4000 characters with a valid request ID")
    async with _admission, pool().acquire() as conn, conn.transaction():
        from deadfall.sidequestion.snapshots import lock_parent
        from deadfall.db.lifecycle import LifecycleConflict

        try:
            await lock_parent(conn, refs)
        except LifecycleConflict as exc:
            raise HTTPException(409, str(exc)) from exc
        if refs.get("task_id"):
            unavailable = await conn.fetchval(
                "SELECT id FROM task_archives WHERE task_id=$1 AND state IN "
                "('archive_queued','archiving','ready','delete_queued','deleting') LIMIT 1",
                refs["task_id"],
            )
            if refs["task_id"] in get_runtime().blocked_tasks or unavailable:
                raise HTTPException(409, "task is unavailable while archived, deleting, or being archived")
        session = await conn.fetchrow("SELECT * FROM side_question_sessions WHERE session_key=$1 FOR UPDATE", key)
        if not session:
            raise HTTPException(409, "no context snapshot yet; run the main Agent first")
        existing = await conn.fetchrow(
            "SELECT * FROM side_question_requests WHERE session_key=$1 AND generation=$2 AND client_id=$3",
            key,
            session["generation"],
            client_id,
        )
        if existing:
            if existing["question"] != question:
                raise HTTPException(409, "the same request ID cannot be used for a different question")
            return exchange(existing)
        if await conn.fetchval("SELECT id FROM side_question_requests WHERE session_key=$1 AND status='running'", key):
            raise HTTPException(409, "a side question is already running")
        if sum(not run.done for run in _runs.values()) >= 4:
            raise HTTPException(429, "side-question requests hit the concurrency limit, please retry later")
        snapshot = _object(session["snapshot"])
        try:
            profile = await side_profile(snapshot, conn)
        except (KeyError, ValueError) as exc:
            raise HTTPException(409, str(exc)) from exc
        ident = uuid.uuid4().hex
        row = await insert(
            "side_question_requests",
            {
                "id": ident,
                "session_key": key,
                "generation": session["generation"],
                "client_id": client_id,
                "question": question,
                "status": "running",
                "model": snapshot["model"],
                "snapshot_at": datetime.fromisoformat(snapshot["captured_at"]),
            },
            connection=conn,
        )
        run = Run(task_id=refs.get("task_id"))
        _runs[ident] = run
    run.task = asyncio.create_task(_respond(ident, question, snapshot, run, profile, refs, session["generation"]))
    return JSONResponse(jsonable_encoder(exchange(row)), status_code=202)


@router.get("/side-questions/{ident}/events")
async def events(ident: str, request: Request):
    first = await get("side_question_requests", ident)
    if not first:
        raise HTTPException(404, "side question not found")

    async def stream():
        sequence, ticks = -1, 0
        row = first
        while not await request.is_disconnected():
            if row is None:
                yield "event: cleared\ndata: {}\n\n"
                return
            if row["sequence"] > sequence:
                sequence = row["sequence"]
                yield f"id: {sequence}\nevent: snapshot\ndata: {json.dumps(jsonable_encoder(exchange(row)))}\n\n"
            if row["status"] != "running":
                return
            await asyncio.sleep(0.25)
            ticks += 1
            if ticks % 60 == 0:
                yield ": keepalive\n\n"
            row = await get("side_question_requests", ident)

    return StreamingResponse(
        stream(), media_type="text/event-stream", headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"}
    )


@router.post("/side-questions/{ident}/cancel")
async def cancel(ident: str):
    row = await get("side_question_requests", ident)
    if row is None:
        raise HTTPException(404, "side question not found")
    await _cancel_run(ident)
    return {"cancelled": True}


async def _cancel_run(ident):
    if (run := _runs.get(ident)) and not run.done:
        if run.task:
            run.task.cancel()
            await asyncio.gather(run.task, return_exceptions=True)
        run.done = True
        run.changed.set()
    # A task can be cancelled before its coroutine ever enters its finally block.
    await pool().execute(
        "UPDATE side_question_requests SET status='cancelled',sequence=sequence+1 WHERE id=$1 AND status='running'",
        ident,
    )


@router.delete("/conversations/{conv_id}/side-questions")
@router.delete("/tasks/{task_id}/chat/side-questions")
@router.delete("/tasks/{task_id}/intents/{iid}/side-questions")
async def clear(request: Request):
    key, _, _ = await context(request)
    async with _admission:
        for row in await pool().fetch(
            "SELECT id FROM side_question_requests WHERE session_key=$1 AND status='running'", key
        ):
            await cancel(row["id"])
        async with pool().acquire() as conn, conn.transaction():
            await conn.execute("DELETE FROM side_question_requests WHERE session_key=$1", key)
            await conn.execute(
                "UPDATE side_question_sessions SET generation=generation+1,memory='{}'::jsonb WHERE session_key=$1", key
            )
    return {"cleared": True}


async def close():
    for ident, run in list(_runs.items()):
        if not run.done:
            await _cancel_run(ident)
    _runs.clear()


async def drain_task(task_id):
    """Seal side answers before a task's archive takes its database snapshot."""
    async with _admission:
        for ident, run in list(_runs.items()):
            if run.task_id == int(task_id) and not run.done:
                await _cancel_run(ident)


async def recover():
    """A process restart must not leave persisted requests permanently busy."""
    await pool().execute(
        "UPDATE side_question_requests SET status='interrupted',error='service restarted',sequence=sequence+1 "
        "WHERE status='running'"
    )
