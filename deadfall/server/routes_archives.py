from __future__ import annotations

import hashlib
import asyncio
import logging
from pathlib import Path

from fastapi import APIRouter, Depends, HTTPException, Request

from deadfall.db.connection import pool
from deadfall.db.records import decoded, get, delete, insert, update
from deadfall.server.auth import require_auth, require_permission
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
    prefix = {"archive": ("archive_", "archiving"), "restore": ("restore_", "restoring"), "delete": ("delete_", "deleting")}[operation]
    if ident in _jobs and not _jobs[ident].done():
        current = await archive(ident)
        if not current["state"].startswith(prefix):
            raise HTTPException(409, "another archive operation is in progress")
        return current
    async with pool().acquire() as conn, conn.transaction():
        current = await conn.fetchrow("SELECT * FROM task_archives WHERE id=$1 FOR UPDATE", ident)
        if not current:
            raise HTTPException(404, "archive not found")
        active = current["state"] in ("archive_queued", "archiving", "restore_queued", "restoring", "delete_queued", "deleting")
        if active and not current["state"].startswith(prefix):
            raise HTTPException(409, "another archive operation is in progress")
        queued = await update(
            "task_archives", ident, {"state": operation + "_queued", "phase": "queued", "progress": 0, "error": ""},
            connection=conn)

    async def run():
        from deadfall.server.task_file_operations import operation_slot
        state = {"archive": "archiving", "restore": "restoring", "delete": "deleting"}[operation]
        async with operation_slot(), pool().acquire() as claim:
            key = 7_338_000_000_000 + ident
            if not await claim.fetchval("SELECT pg_try_advisory_lock($1)", key):
                return
            try:
                current = await get("task_archives", ident)
                if not current or current["state"] not in (operation+"_queued", state):
                    return
                await update("task_archives", ident, {"state": state, "phase": operation})
                if operation == "archive":
                    local_path = await create_archive(row["task_id"], str(Path(_data_dir) / "archives"))
                    from deadfall.server.archive_s3 import S3ArchiveStore, load_s3_config

                    s3_cfg = await load_s3_config()
                    if s3_cfg.is_s3_active():
                        s3_key = s3_cfg.make_key(row["task_id"])
                        await update("task_archives", ident, {"phase": "uploading_s3", "progress": 90})
                        await S3ArchiveStore(s3_cfg).upload_file(local_path, s3_key)
                        await update(
                            "task_archives",
                            ident,
                            {
                                "storage_backend": "s3",
                                "s3_bucket": s3_cfg.bucket,
                                "s3_key": s3_key,
                                "encryption_mode": s3_cfg.encryption_mode,
                                "archive_path": "",
                                "phase": "ready",
                                "progress": 100,
                            },
                        )
                        try:
                            Path(local_path).unlink(missing_ok=True)
                        except OSError:
                            pass
                    return await archive(ident)
                elif operation == "restore":
                    return await restore_now(ident)
                else:
                    return await remove_now(ident)
            except Exception as exc:
                log.exception("archive %d %s failed", ident, operation)
                await update("task_archives", ident, {"state": operation + "_failed", "phase": "failed", "error": str(exc)})
            finally:
                await claim.execute("SELECT pg_advisory_unlock($1)", key)

    _jobs[ident] = asyncio.create_task(run(), name=f"archive-{operation}-{ident}")
    return archive_dto(queued)


def archive_dto(row):
    data = decoded(row)
    data["category_id"] = data.pop("category_id_snapshot", None)
    data["category_name"] = data.pop("category_name_snapshot", "")
    data.setdefault("storage_backend", "local")
    data.setdefault("s3_bucket", "")
    data.setdefault("s3_key", "")
    data.setdefault("encryption_mode", "")
    return data


@router.get("/task-archives/storage")
async def get_archive_storage():
    from deadfall.server.archive_s3 import load_s3_config

    return (await load_s3_config()).public_dict()


@router.put("/task-archives/storage", dependencies=[Depends(require_permission("archives:manage"))])
async def save_archive_storage(body: dict):
    from deadfall.server.archive_s3 import save_s3_config

    try:
        cfg = await save_s3_config(body)
    except ValueError as exc:
        raise HTTPException(400, str(exc)) from exc
    return cfg.public_dict()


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
    async with pool().acquire() as conn, conn.transaction():
        task = await conn.fetchrow("SELECT * FROM tasks WHERE id=$1 FOR UPDATE", task_id)
        if not task or task["deleted_at"] and not task["archived_at"]:
            raise HTTPException(404, "task not found")
        row = decoded(await conn.fetchrow("SELECT * FROM task_archives WHERE task_id=$1", task_id))
        if row and row["state"] == "ready":
            return archive_dto(row)
        if task["status"] == "running" or task["queued"] or task["deleting_at"]:
            raise HTTPException(409, "pause the task before archiving")
        if row and row["state"].startswith(("restore", "delet")):
            raise HTTPException(409, "archive operation is in progress")
        if await conn.fetchval(
            "SELECT 1 FROM task_relations r JOIN tasks t ON t.id=r.task_id WHERE r.source_task_id=$1 AND t.deleted_at IS NULL AND t.archived_at IS NULL LIMIT 1",
            task_id,
        ):
            raise HTTPException(409, "task is a source of an unarchived task")
        if not row:
            row = await insert("task_archives", {
                "task_id": task_id, "state": "archive_queued", "phase": "queued",
                "task_name": task["name"], "task_description": task["description"],
                "task_goal": task["goal"], "original_status": task["status"],
            }, connection=conn)
        else:
            row = await update("task_archives", row["id"], {"state": "archive_queued"}, connection=conn)
    return await queue_job(row, "archive")


@router.post("/task-archives/{ident}/restore", status_code=202)
async def restore(ident: int):
    row = await archive(ident)
    if row["state"] not in ("ready", "restore_failed", "restore_queued", "restoring"):
        raise HTTPException(409, "archive is not ready to restore")
    return await queue_job(row, "restore")


async def restore_now(ident: int):
    row = await archive(ident)
    is_s3 = row.get("storage_backend") == "s3" and bool(row.get("s3_key"))
    temp_download: Path | None = None
    if is_s3:
        from deadfall.server.archive_s3 import S3ArchiveStore, load_s3_config

        s3_cfg = await load_s3_config()
        if not s3_cfg.is_s3_active():
            raise HTTPException(409, "S3 archive storage is not configured to restore this archive")
        temp_download = Path(_data_dir).resolve() / "archives" / f".restore_{ident}.tar.zst"
        await S3ArchiveStore(s3_cfg).download_file(
            row["s3_key"], temp_download, encryption_mode=row.get("encryption_mode", "")
        )
        path = temp_download
    else:
        path = managed_archive(row["archive_path"])
    if not path.is_file() or file_hash(path) != row["sha256"]:
        if temp_download is not None:
            temp_download.unlink(missing_ok=True)
        raise HTTPException(409, "archive integrity check failed")
    try:
        task_id = await restore_archive(str(path), data_dir=_data_dir or None, expected_task_id=row["task_id"])
    except ValueError as exc:
        if temp_download is not None:
            temp_download.unlink(missing_ok=True)
        raise HTTPException(409, str(exc)) from exc
    from deadfall.server import task_file_operations as files
    saved = await archive(ident)
    cleanup_paths = [str(path.relative_to(Path(_data_dir).resolve()))] if path.exists() else []
    async with pool().acquire() as conn, conn.transaction():
        operation = await files.prepare(task_id, "archive_cleanup", {
            "cleanup": cleanup_paths,
            "warnings": saved.get("warnings", []), "result": "restored"}, connection=conn)
        await delete("task_archives", ident, connection=conn)
        await files.committed(conn, operation)
    if is_s3:
        try:
            from deadfall.server.archive_s3 import S3ArchiveStore, load_s3_config

            s3_cfg = await load_s3_config()
            if s3_cfg.is_s3_active():
                await S3ArchiveStore(s3_cfg).delete_object(row["s3_key"])
        except Exception:
            log.warning("failed to remove restored S3 archive %s", row.get("s3_key"), exc_info=True)
    warning = await files.finish(operation, _data_dir)
    return {**saved, "restored": task_id, "phase": "restored", "progress": 100,
            **({"warning": warning} if warning else {})}


@router.delete("/task-archives/{ident}", status_code=202)
async def remove(ident: int):
    row = await archive(ident)
    if row["state"] not in ("ready", "delete_failed", "delete_queued", "deleting"):
        raise HTTPException(409, "only a completed cold archive can be deleted")
    return await queue_job(row, "delete")


async def remove_now(ident: int):
    from deadfall.server import task_file_operations as files
    row = await archive(ident)
    async with files.task_guard(row["task_id"]):
        return await _remove_now(ident, row)


def managed_archive(value):
    from deadfall.server.task_file_operations import managed
    root = Path(_data_dir).resolve()
    path = Path(value)
    try:
        relative = path.relative_to(root)
    except ValueError as exc:
        raise HTTPException(409, "archive path is outside the data directory") from exc
    if not relative.parts or relative.parts[0] != "archives":
        raise HTTPException(409, "archive path is outside the archive directory")
    try:
        return managed(root, relative)
    except ValueError as exc:
        raise HTTPException(409, str(exc)) from exc


def file_hash(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


async def _remove_now(ident, row):
    from deadfall.server import task_file_operations as files
    path = managed_archive(row["archive_path"]) if row.get("archive_path") else None
    async with pool().acquire() as conn, conn.transaction():
        task = await conn.fetchrow("SELECT * FROM tasks WHERE id=$1 FOR UPDATE", row["task_id"])
        if task and (task["archived_at"] is None or task["deleted_at"] is None):
            raise HTTPException(409, "cannot delete the archive of a live task")
        if await conn.fetchval(
            "SELECT EXISTS(SELECT 1 FROM task_archives WHERE id<>$1 AND $2=ANY(source_task_ids)) "
            "OR EXISTS(SELECT 1 FROM task_relations WHERE source_task_id=$2)", ident, row["task_id"]):
            raise HTTPException(409, "archive is still a source of another task or archive")
        operation = await files.prepare(row["task_id"], "archive_cleanup", {
            "cleanup": [str(path.relative_to(Path(_data_dir).resolve()))] if path else [],
            "result": "archive_deleted"}, connection=conn)
        await delete("task_archives", ident, connection=conn)
        task = await conn.fetchrow("DELETE FROM tasks WHERE id=$1 RETURNING exploration_id", row["task_id"])
        if task:
            await conn.execute("DELETE FROM explorations WHERE id=$1", task["exploration_id"])
        await files.committed(conn, operation)
    warning = await files.finish(operation, _data_dir)
    if row.get("storage_backend") == "s3" and row.get("s3_key"):
        try:
            from deadfall.server.archive_s3 import S3ArchiveStore, load_s3_config

            s3_cfg = await load_s3_config()
            if s3_cfg.is_s3_active():
                await S3ArchiveStore(s3_cfg).delete_object(row["s3_key"])
        except Exception:
            log.warning("failed to delete S3 archive %s", row.get("s3_key"), exc_info=True)
    return {**row, "deleted": ident, "phase": "deleted", **({"warning": warning} if warning else {})}


@router.post("/tasks/archive/batch")
async def archive_batch(body: dict, request: Request):
    items = []
    ids = batch_ids(body.get("task_ids", []))
    # Dependents must archive before sources, irrespective of input order.
    edges = await pool().fetch("SELECT task_id,source_task_id FROM task_relations WHERE task_id=ANY($1::bigint[]) AND source_task_id=ANY($1::bigint[])", ids)
    pending, ordered = set(ids), []
    while pending:
        ready = [i for i in ids if i in pending and not any(e["source_task_id"] == i and e["task_id"] in pending for e in edges)]
        if not ready:
            raise HTTPException(409, "task inheritance contains a cycle")
        ordered.extend(ready)
        pending.difference_update(ready)
    for value in ordered:
        try:
            row = await create(int(value), request)
            job = _jobs.get(row["id"])
            if job:
                await asyncio.shield(job)
                row = await archive(row["id"])
                if row["state"] != "ready":
                    raise HTTPException(409, row.get("error") or "archive did not complete")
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
    ids = batch_ids(body.get("ids", body.get("archive_ids", [])))
    if ids:
        rows = await pool().fetch("SELECT id,task_id,source_task_ids FROM task_archives WHERE id=ANY($1::bigint[])", ids)
        ordered, pending = [], set(ids)
        while pending:
            tasks = {r["task_id"]: r["id"] for r in rows if r["id"] in pending}
            if callback is restore:
                ready = [i for i in ids if i in pending and not any(r["id"] == i and any(s in tasks for s in (r["source_task_ids"] or [])) for r in rows)]
            else:
                ready = [i for i in ids if i in pending and not any(
                    r["id"] in pending and any(tasks.get(s) == i for s in (r["source_task_ids"] or [])) for r in rows)]
            if not ready:
                raise HTTPException(409, "archive inheritance contains a cycle")
            ordered.extend(ready)
            pending.difference_update(ready)
        ids = ordered
    for value in ids:
        try:
            result = await callback(int(value))
            job = _jobs.get(int(value))
            if job:
                completed = await asyncio.shield(job)
                current = await get("task_archives", int(value))
                if current and current["state"].endswith("_failed"):
                    raise HTTPException(409, current.get("error") or "archive operation failed")
                if isinstance(completed, dict):
                    result = completed
            items.append({"id": str(value), "archive_id": int(value), "queued": True, "ok": True, "archive": result})
        except (ValueError, HTTPException) as exc:
            items.append({"id": str(value), "queued": False, "ok": False, "error": getattr(exc, "detail", str(exc))})
    return {"items": items}


def batch_ids(values):
    if not isinstance(values, list) or len(values) > 100:
        raise HTTPException(400, "batch requires at most 100 IDs")
    if any(type(value) not in (int, str) or not str(value).isdecimal() or int(value) <= 0 for value in values):
        raise HTTPException(400, "invalid batch ID")
    return list(dict.fromkeys(int(value) for value in values))
