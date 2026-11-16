"""Validate a complete portable archive before atomically importing any exchange."""

from __future__ import annotations
import base64
import hashlib
import json
import math
import re
from datetime import datetime, timezone

from deadfall.traffic.proxy import TrafficEntry
from deadfall.traffic.store import TrafficStore


def read_entries(source):
    data = json.loads(source.read_text())
    if not isinstance(data, dict) or data.get("version") != 1:
        raise ValueError("unsupported traffic archive version")
    if not isinstance(data.get("exchanges"), list) or not isinstance(data.get("blobs"), list):
        raise ValueError("invalid traffic archive manifest")
    bodies = {}
    for digest in data["blobs"]:
        if not isinstance(digest, str) or not re.fullmatch("[0-9a-f]{64}", digest):
            raise ValueError("invalid archived traffic blob")
        path = source.parent / "blobs" / (digest + ".bin")
        if path.is_symlink():
            raise ValueError("archive blob cannot be a symlink")
        raw = path.read_bytes()
        if hashlib.sha256(raw).hexdigest() != digest:
            raise ValueError("traffic blob checksum mismatch")
        bodies[digest] = raw
    entries, ids = [], set()
    for item in data["exchanges"]:
        if not isinstance(item, dict):
            raise ValueError("invalid exchange")
        for key in ("id", "host", "url", "method"):
            if not isinstance(item.get(key), str) or not item[key].strip():
                raise ValueError("invalid exchange " + key)
        if item["id"] in ids:
            raise ValueError("duplicate archived exchange ID")
        ids.add(item["id"])
        resolved = {}
        for role in ("req", "resp"):
            digest = item.get(role + "_blob")
            if digest:
                if digest not in bodies:
                    raise ValueError("archive traffic body is missing")
                raw = bodies[digest]
            else:
                raw = base64.b64decode(item.get(role + "_body") or "", validate=True)
            if type(item.get(role + "_len")) is not int or len(raw) != item[role + "_len"]:
                raise ValueError("archive traffic length mismatch")
            resolved[role] = raw
        if (
            type(item.get("status")) is not int
            or not isinstance(item.get("ts"), (int, float))
            or not math.isfinite(item["ts"])
        ):
            raise ValueError("invalid exchange metadata")
        entries.append(
            TrafficEntry(
                id=item["id"],
                host=item["host"],
                url=item["url"],
                method=item["method"],
                status=item["status"],
                content_type=item.get("content_type", ""),
                req_header=item.get("req_head", ""),
                resp_header=item.get("resp_head", ""),
                req_body=resolved["req"],
                resp_body=resolved["resp"],
                captured_at=datetime.fromtimestamp(item["ts"], timezone.utc),
                task_id=item.get("task_id"),
            )
        )
    return entries


async def install(data_dir, source, operation_id=None):
    if operation_id is not None and (type(operation_id) is not int or operation_id <= 0):
        raise ValueError("invalid traffic import operation")
    entries = read_entries(source)
    store = TrafficStore(str(data_dir))
    await store.open()
    created = []
    try:
        async with store._write_lock:
            await store._db.execute("BEGIN IMMEDIATE")
            try:
                for entry in entries:
                    async with store._db.execute("SELECT 1 FROM exchanges WHERE id=?", (entry.id,)) as cursor:
                        if await cursor.fetchone():
                            continue
                    refs = []
                    for raw in (entry.req_body, entry.resp_body):
                        digest = hashlib.sha256(raw).hexdigest()
                        path = store.blob_path(digest)
                        existed = path.exists()
                        ref = store._store_body(raw)
                        if ref.startswith("blob:") and not existed:
                            created.append(path)
                        refs.append(ref)
                    await store._db.execute(
                        """INSERT INTO exchanges(id,host,url,method,status,content_type,req_head,resp_head,
                        req_body_ref,resp_body_ref,req_len,resp_len,captured_at,task_id) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                        (
                            entry.id,
                            entry.host,
                            entry.url,
                            entry.method,
                            entry.status,
                            entry.content_type,
                            entry.req_header,
                            entry.resp_header,
                            *refs,
                            len(entry.req_body),
                            len(entry.resp_body),
                            entry.captured_at.timestamp(),
                            entry.task_id,
                        ),
                    )
                    await store._index(
                        entry.id,
                        entry.req_header,
                        entry.resp_header,
                        entry.req_body,
                        entry.resp_body,
                        entry.content_type,
                    )
                    if operation_id is not None:
                        await store._db.execute(
                            "INSERT INTO import_receipts(operation_id,exchange_id) VALUES(?,?)",
                            (operation_id, entry.id),
                        )
                await store._db.commit()
            except BaseException:
                await store._db.rollback()
                for path in created:
                    path.unlink(missing_ok=True)
                raise
    finally:
        await store.close()


async def settle_import(data_dir, operation_id, commit=True):
    """Idempotently finalize or roll back only rows this operation inserted."""
    if type(operation_id) is not int or operation_id <= 0:
        raise ValueError("invalid traffic import operation")
    store = TrafficStore(str(data_dir))
    await store.open()
    try:
        async with store._write_lock:
            await store._db.execute("BEGIN IMMEDIATE")
            try:
                if not commit:
                    selector = "SELECT exchange_id FROM import_receipts WHERE operation_id=?"
                    await store._db.execute(f"DELETE FROM exchanges_fts WHERE id IN ({selector})", (operation_id,))
                    await store._db.execute(f"DELETE FROM exchanges WHERE id IN ({selector})", (operation_id,))
                await store._db.execute("DELETE FROM import_receipts WHERE operation_id=?", (operation_id,))
                await store._db.commit()
            except BaseException:
                await store._db.rollback()
                raise
            if not commit:
                await store._db.execute("BEGIN IMMEDIATE")
                try:
                    await store._gc_blobs()
                    await store._db.commit()
                except BaseException:
                    await store._db.rollback()
                    raise
    finally:
        await store.close()
