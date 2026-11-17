from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path

from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.responses import JSONResponse

from deadfall.db.connection import pool
from deadfall.db.records import get, insert, update, delete
from deadfall.db.settings import get_setting, set_setting
from deadfall.server.auth import require_auth
from deadfall.server.conversation_runtime import get_runtime
from deadfall.server.file_paths import within

router = APIRouter(prefix="/api", tags=["conversations"], dependencies=[Depends(require_auth)])
_llm_pool = None


def set_llm_pool(value):
    global _llm_pool
    _llm_pool = value


async def conversation(ident):
    row = await get("conversations", ident)
    if not row:
        raise HTTPException(404, "conversation not found")
    return row


@router.get("/conversations")
async def list_conversations(agent_key: str = ""):
    rows = await pool().fetch(
        "SELECT * FROM conversations WHERE ($1='' OR agent_key=$1) ORDER BY pinned_at DESC NULLS LAST,updated_at DESC",
        agent_key,
    )
    return {"conversations": [{**dict(r), "running": get_runtime().running(r["id"])} for r in rows]}


@router.post("/conversations")
async def create_conversation(body: dict):
    if "target_gate" in body and type(body["target_gate"]) is not bool:
        raise HTTPException(400, "target_gate must be boolean")
    key = str(body.get("agent_key", "assistant")).strip()
    title = str(body.get("title") or "").strip()
    if len(title) > 200 or len(key) > 100:
        raise HTTPException(400, "conversation title or agent key too long")
    if not await get("agents", key, key_column="key"):
        raise HTTPException(400, "agent not found")
    profile = int(body["llm_profile_id"]) if body.get("llm_profile_id") else None
    if profile and not await get("llm_profiles", profile):
        raise HTTPException(400, "profile not found")
    return await insert("conversations", {"agent_key": key, "title": title, "llm_profile_id": profile,
                                        "target_gate": body.get("target_gate", False)})


@router.get("/conversations/{ident}")
async def get_conversation(ident: int):
    return await conversation(ident)


@router.patch("/conversations/{ident}")
async def edit_conversation(ident: int, body: dict):
    existing = await conversation(ident)
    data = {}
    if "target_gate" in body:
        if type(body["target_gate"]) is not bool:
            raise HTTPException(400, "target_gate must be boolean")
        data["target_gate"] = body["target_gate"]
    if "title" in body:
        data["title"] = str(body["title"]).strip()
        if len(data["title"]) > 200:
            raise HTTPException(400, "title too long")
    if "pinned" in body:
        data["pinned_at"] = (existing.get("pinned_at") or datetime.now(timezone.utc)) if body["pinned"] else None
    if not data:
        raise HTTPException(400, "no supported conversation fields")
    return await update("conversations", ident, data)


@router.patch("/conversations/{ident}/profile")
async def profile(ident: int, body: dict):
    await conversation(ident)
    await update(
        "conversations", ident, {"llm_profile_id": int(body["llm_profile_id"]) if body.get("llm_profile_id") else None}
    )
    return {"ok": True}


@router.delete("/conversations/{ident}")
async def delete_conversation(ident: int):
    await conversation(ident)
    await get_runtime().stop(ident)
    await delete("conversations", ident)
    return {"deleted": ident}


@router.post("/conversations/delete/batch")
async def delete_batch(body: dict):
    ids = body.get("ids")
    if not isinstance(ids, list) or not 1 <= len(ids) <= 100:
        raise HTTPException(400, "ids must contain 1 to 100 positive unique identifiers")
    try:
        values = [int(value) for value in ids]
        if any(type(value) not in (int, str) for value in ids) or any(value <= 0 or value > 2**63-1 for value in values) or len(set(values)) != len(values):
            raise ValueError()
    except (TypeError, ValueError):
        raise HTTPException(400, "ids must contain 1 to 100 positive unique identifiers")
    result = []
    for ident in values:
        try:
            await delete_conversation(int(ident))
            result.append({"id": ident, "ok": True})
        except (HTTPException, ValueError) as exc:
            result.append({"id": ident, "ok": False, "error": getattr(exc, "detail", str(exc))})
    return {"items": result}


@router.get("/conversations/{ident}/messages")
async def messages(ident: int, since: int = 0, before: int = 0, limit: int = 100):
    await conversation(ident)
    if since < 0 or before < 0:
        raise HTTPException(400, "invalid message cursor")
    limit = min(1000 if since else 500, max(1, limit))
    order = "ASC" if since else "DESC"
    rows = await pool().fetch(
        f"SELECT * FROM conversation_activities WHERE conversation_id=$1 AND id>$2 AND ($3::bigint=0 OR id<$3) ORDER BY id {order} LIMIT $4",
        ident,
        since,
        before,
        limit + 1,
    )
    has_more = len(rows) > limit
    rows = list(rows[:limit]) if since else list(reversed(rows[:limit]))
    items = [{**dict(r), "seq": r["id"], "ts": r["created_at"].isoformat()} for r in rows]
    return {
        "items": items,
        "cursor": rows[-1]["id"] if rows else since,
        "running": get_runtime().running(ident),
        "hasMore": has_more,
    }


@router.get("/conversations/{ident}/messages/{seq}")
async def message_detail(ident: int, seq: int):
    row = await pool().fetchrow(
        "SELECT detail FROM conversation_activities WHERE conversation_id=$1 AND id=$2", ident, seq
    )
    if not row:
        raise HTTPException(404, "message not found")
    return {"detail": row["detail"]}


@router.post("/conversations/{ident}/messages", status_code=202)
async def send_message(ident: int, body: dict):
    await conversation(ident)
    message = body.get("message", "").strip()
    if not message and not body.get("attachments"):
        raise HTTPException(400, "message or attachments required")
    original_message = message
    message = await prepare_message(
        message, body.get("attachments", []), Path(get_runtime().data_dir) / "conversations" / str(ident)
    )
    try:
        await get_runtime().start(ident, message, original_message=original_message)
    except ValueError as exc:
        raise HTTPException(409, str(exc)) from exc
    return {"status": "accepted"}


@router.post("/conversations/{ident}/stop")
async def stop(ident: int):
    return {"status": "stopping" if await get_runtime().stop(ident) else "idle"}


async def task_conversation(task_id, segment=None):
    task = await get("tasks", task_id)
    if not task or task["deleted_at"]:
        raise HTTPException(404, "task not found")
    if segment is None:
        segment = int(await get_setting(f"main.segment.{task_id}", 0))
    setting = f"task.chat.{task_id}" + (f".{segment}" if segment else "")
    current = await get_setting(setting)
    if current and await get("conversations", int(current)):
        return int(current)
    row = await create_conversation({"agent_key": "mainagent", "title": f"Task {task_id}, session {segment}"})
    await set_setting(setting, str(row["id"]))
    return row["id"]


@router.post("/chat")
async def chat(body: dict, task: str = ""):
    from deadfall.server.routes_explorations import resolve_task

    row = await resolve_task(task or str(body.get("task_id") or body.get("id") or ""))
    task_id = row["id"]
    segment = int(body.get("seg", await get_setting(f"main.segment.{task_id}", 0)) or 0)
    if segment < 0:
        raise HTTPException(400, "invalid segment")
    text = body.get("message", "").strip()
    if not text and not body.get("attachments"):
        raise HTTPException(400, "message or attachments required")
    original_message = text
    text = await prepare_message(
        text, body.get("attachments", []), Path(get_runtime().data_dir) / "tasks" / str(task_id)
    )
    if _llm_pool is not None and not any(_llm_pool.usable(p) for p in _llm_pool._profiles):
        from deadfall.db.task_context import task_chain_snapshot
        _, chain = await task_chain_snapshot(task_id)
        if not chain:
            from deadfall.server.rule_chat import respond
            return await respond(row, original_message, main_seg=segment)
    ident = await task_conversation(task_id, segment)
    try:
        await get_runtime().start(ident, text, task_id=task_id, main_seg=segment, original_message=original_message)
    except ValueError as exc:
        raise HTTPException(409, str(exc)) from exc
    return JSONResponse({"status": "accepted", "mode": "llm"}, status_code=202)


@router.get("/tasks/{task_id}/chat/status")
async def chat_status(task_id: int):
    if not await get("tasks", task_id):
        raise HTTPException(404, "task not found")
    return {"running": get_runtime().task_running(task_id)}


@router.post("/tasks/{task_id}/chat/stop")
async def stop_chat(task_id: int):
    if not await get("tasks", task_id):
        raise HTTPException(404, "task not found")
    return {"status": "stopping" if await get_runtime().stop_task(task_id) else "idle"}


@router.get("/chat/mentions")
async def mentions(q: str = "", kind: str = "", cursor: str = ""):
    from deadfall.server.chat_mentions import search

    return await search(kind, q, cursor)


@router.post("/chat/upload")
async def upload(request: Request):
    from contextlib import AsyncExitStack
    from deadfall.db.lifecycle import lock_task, LifecycleConflict
    import re
    receive = request._receive
    received = 0
    async def bounded_receive():
        nonlocal received
        event = await receive()
        received += len(event.get("body", b""))
        if received > 128 * 1024 * 1024:
            raise HTTPException(413, "whole upload request exceeds 128 MiB")
        return event
    request._receive = bounded_receive
    saved_paths = []
    try:
        async with request.form(max_part_size=64*1024*1024) as form, AsyncExitStack() as stack:
            task_id = form.get("task_id") or request.query_params.get("task_id")
            conv_id = form.get("conversation_id") or request.query_params.get("conversation_id")
            scope, ident = request.query_params.get("scope"), request.query_params.get("id", "")
            if scope:
                if scope not in ("task", "session", "staging") or not re.fullmatch(r"[A-Za-z0-9_-]+", ident):
                    raise HTTPException(400, "invalid scope or id")
                if scope == "task":
                    task_id = int(ident)
                elif scope == "session":
                    conv_id = int(ident)
                relative = f"{ {'task':'tasks','session':'conversations','staging':'drafts'}[scope] }/{ident}/uploads"
            elif conv_id:
                relative = f"conversations/{int(conv_id)}/uploads"
            elif task_id:
                relative = f"tasks/{int(task_id)}/uploads"
            else:
                raise HTTPException(400, "conversation_id or task_id required")
            if task_id or conv_id:
                conn = await stack.enter_async_context(pool().acquire())
                await stack.enter_async_context(conn.transaction())
                if task_id:
                    try:
                        await lock_task(conn, int(task_id), shared=True)
                    except LifecycleConflict as exc:
                        raise HTTPException(409, str(exc)) from exc
                if conv_id and not await conn.fetchval("SELECT id FROM conversations WHERE id=$1 FOR SHARE",int(conv_id)):
                    raise HTTPException(404,"conversation not found")
            root = Path(request.app.state.data_dir).resolve()
            directory = within(root, relative)
            directory.mkdir(parents=True, exist_ok=True)
            saved, total = [], 0
            for _, file in form.multi_items():
                if not hasattr(file,"filename"):
                    continue
                dest = within(directory,Path(file.filename or "upload").name,allow_root=False)
                stem,suffix,count = dest.stem,dest.suffix,0
                while dest.exists():
                    count += 1
                    dest=within(directory,f"{stem}-{count}{suffix}",allow_root=False)
                data=await file.read(64*1024*1024+1)
                total += len(data)
                if len(data)>64*1024*1024 or total>128*1024*1024:
                    raise HTTPException(413,"upload too large")
                with dest.open("xb") as output:
                    saved_paths.append(dest)
                    output.write(data)
                saved.append({"name":dest.name,"path":"uploads/"+dest.name,"size":len(data),"abs":str(dest)})
            if not saved:
                raise HTTPException(400,"missing upload file")
            return {"attachments":saved,"files":saved}
    except BaseException:
        for dest in saved_paths:
            dest.unlink(missing_ok=True)
        raise
    finally:
        request._receive = receive


async def prepare_message(message, attachments, root):
    from deadfall.server.chat_mentions import parse_mentions, resolve_mentions

    context = await resolve_mentions(parse_mentions(message))
    if context:
        message += "\n\nReferenced records:\n" + context
    if attachments:
        manifest = []
        for item in attachments:
            path = within(root, item.get("path", ""), allow_root=False)
            if not path.is_file() or "uploads" not in path.relative_to(root.resolve()).parts[:1]:
                raise HTTPException(400, "attachment is not an uploaded file in this session")
            manifest.append(str(path))
        message += "\n\nUploaded files:\n" + "\n".join(manifest)
    return message
