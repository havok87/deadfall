from __future__ import annotations

import hashlib
import asyncio
import logging
from pathlib import Path

from fastapi import APIRouter, Depends, HTTPException, Request

from deadfall.db.connection import pool
from deadfall.db.records import decoded, get, delete, insert, update
from deadfall.server.auth import require_auth
from deadfall.server.task_archive_package import create_archive, restore_archive

router = APIRouter(prefix="/api", tags=["archives"], dependencies=[Depends(require_auth)])
_jobs: dict[int, asyncio.Task] = {}
_data_dir = ""
log = logging.getLogger("deadfall.archives")


async def start(data_dir):
    global _data_dir
    _data_dir = data_dir
    for row in await pool().fetch(
        "SELECT * FROM task_archives WHERE state IN ('archive_queued','archiving','restore_queued','restoring','delete_queued','deleting')"
    ):
        operation = (
            "restore"
            if row["state"].startswith("restor")
            else "delete"
            if row["state"].startswith("delet")
            else "archive"
        )
        await queue_job(decoded(row), operation)


async def close():
    if _jobs:
        await asyncio.gather(*list(_jobs.values()), return_exceptions=True)
    _jobs.clear()


async def queue_job(row, operation):
    ident = row["id"]
    if ident in _jobs and not _jobs[ident].done():
        return await archive(ident)
    queued = await update(
        "task_archives", ident, {"state": operation + "_queued", "phase": "queued", "progress": 0, "error": ""}
    )

    async def run():
        state = {"archive": "archiving", "restore": "restoring", "delete": "deleting"}[operation]
        try:
            await update("task_archives", ident, {"state": state, "phase": operation})
            if operation == "archive":
                await create_archive(row["task_id"], str(Path(_data_dir) / "archives"))
            elif operation == "restore":
                await restore_now(ident)
            else:
                await remove_now(ident)
        except Exception as exc:
            log.exception("archive %d %s failed", ident, operation)
            await update("task_archives", ident, {"state": operation + "_failed", "phase": "failed", "error": str(exc)})

    _jobs[ident] = asyncio.create_task(run(), name=f"archive-{operation}-{ident}")
    return archive_dto(queued)


def archive_dto(row):
    data = decoded(row)
    data["category_id"] = data.pop("category_id_snapshot", None)
    data["category_name"] = data.pop("category_name_snapshot", "")
    return data


@router.get("/task-archives")
async def list_archives(page: int = 1, size: int = 20, q: str = "", state: str = ""):
    page = max(1, page)
    size = min(200, max(1, size))
    where = "($1='' OR state=$1) AND ($2='' OR task_name ILIKE '%'||$2||'%' OR task_description ILIKE '%'||$2||'%')"
    total = await pool().fetchval(f"SELECT count(*) FROM task_archives WHERE {where}", state, q)
    rows = await pool().fetch(
        f"SELECT * FROM task_archives WHERE {where} ORDER BY requested_at DESC LIMIT $3 OFFSET $4",
        state,
        q,
        size,
        (page - 1) * size,
    )
    return {"items": [archive_dto(r) for r in rows], "total": total, "page": page, "size": size}


@router.get("/task-archives/{ident}")
async def archive(ident: int):
    row = await get("task_archives", ident)
    if not row:
        raise HTTPException(404, "archive not found")
    return archive_dto(row)


@router.post("/tasks/{task_id}/archive", status_code=202)
async def create(task_id: int, request: Request):
    task = await get("tasks", task_id)
    if not task or task["deleted_at"] and not task["archived_at"]:
        raise HTTPException(404, "task not found")
    row = decoded(await pool().fetchrow("SELECT * FROM task_archives WHERE task_id=$1", task_id))
    if row and row["state"] == "ready":
        return archive_dto(row)
    if task["status"] == "running" or task["queued"]:
        raise HTTPException(409, "pause the task before archiving")
    if await pool().fetchval(
        "SELECT 1 FROM task_relations r JOIN tasks t ON t.id=r.task_id WHERE r.source_task_id=$1 AND t.deleted_at IS NULL AND t.archived_at IS NULL LIMIT 1",
        task_id,
    ):
        raise HTTPException(409, "task is a source of an unarchived task")
    if not row:
        row = await insert(
            "task_archives",
            {
                "task_id": task_id,
                "state": "archive_queued",
                "phase": "queued",
                "task_name": task["name"],
                "task_description": task["description"],
                "task_goal": task["goal"],
                "original_status": task["status"],
            },
        )
    return await queue_job(row, "archive")


@router.post("/task-archives/{ident}/restore", status_code=202)
async def restore(ident: int):
    row = await archive(ident)
    if row["state"] not in ("ready", "restore_failed", "restore_queued", "restoring"):
        raise HTTPException(409, "archive is not ready to restore")
    return await queue_job(row, "restore")


async def restore_now(ident: int):
    row = await archive(ident)
    path = Path(row["archive_path"])
    if not path.is_file() or hashlib.sha256(path.read_bytes()).hexdigest() != row["sha256"]:
        raise HTTPException(409, "archive integrity check failed")
    try:
        task_id = await restore_archive(str(path), data_dir=_data_dir or None, expected_task_id=row["task_id"])
    except ValueError as exc:
        raise HTTPException(409, str(exc)) from exc
    await delete("task_archives", ident)
    path.unlink(missing_ok=True)
    return {**row, "restored": task_id, "phase": "restored", "progress": 100}


@router.delete("/task-archives/{ident}", status_code=202)
async def remove(ident: int):
    row = await archive(ident)
    if row["state"] in ("archiving", "archive_queued", "restore_queued", "restoring"):
        raise HTTPException(409, "archive operation is in progress")
    return await queue_job(row, "delete")


async def remove_now(ident: int):
    row = await archive(ident)
    async with pool().acquire() as conn, conn.transaction():
        await delete("task_archives", ident, connection=conn)
        task = await conn.fetchrow("DELETE FROM tasks WHERE id=$1 RETURNING exploration_id", row["task_id"])
        if task:
            await conn.execute("DELETE FROM explorations WHERE id=$1", task["exploration_id"])
    Path(row["archive_path"]).unlink(missing_ok=True)
    return {**row, "deleted": ident, "phase": "deleted"}


@router.post("/tasks/archive/batch")
async def archive_batch(body: dict, request: Request):
    items = []
    for value in dict.fromkeys(body.get("task_ids", [])):
        try:
            row = await create(int(value), request)
            items.append(
                {
                    "id": str(value),
                    "archive_id": row["id"],
                    "queued": row["state"] != "ready",
                    "ok": True,
                    "archive": row,
                }
            )
        except (ValueError, HTTPException) as exc:
            items.append({"id": str(value), "queued": False, "ok": False, "error": getattr(exc, "detail", str(exc))})
    return {"items": items}


@router.post("/task-archives/restore/batch")
@router.post("/task-archives/delete/batch")
async def mutate_batch(body: dict, request: Request):
    items = []
    callback = restore if "/restore/" in request.url.path else remove
    for value in dict.fromkeys(body.get("ids", body.get("archive_ids", []))):
        try:
            result = await callback(int(value))
            items.append({"id": str(value), "archive_id": int(value), "queued": True, "ok": True, "archive": result})
        except (ValueError, HTTPException) as exc:
            items.append({"id": str(value), "queued": False, "ok": False, "error": getattr(exc, "detail", str(exc))})
    return {"items": items}
