from __future__ import annotations

import asyncio
import hashlib
import logging
import os
import tempfile
import weakref
from urllib.parse import urlsplit
import re
from pathlib import Path

import aiosqlite

from deadfall.traffic.proxy import TrafficEntry

log = logging.getLogger("deadfall.traffic.store")

_BLOB_THRESHOLD = 256 * 1024
_BLOB_PREFIX = "blob:"
_LOOP_LOCKS = weakref.WeakKeyDictionary()

_SCHEMA = """
CREATE TABLE IF NOT EXISTS exchanges (
    id TEXT PRIMARY KEY,
    host TEXT NOT NULL,
    url TEXT NOT NULL,
    method TEXT NOT NULL,
    status INTEGER NOT NULL,
    content_type TEXT NOT NULL DEFAULT '',
    req_head TEXT NOT NULL,
    resp_head TEXT NOT NULL,
    req_body_ref TEXT NOT NULL DEFAULT '',
    resp_body_ref TEXT NOT NULL DEFAULT '',
    req_len INTEGER NOT NULL DEFAULT 0,
    resp_len INTEGER NOT NULL DEFAULT 0,
    captured_at REAL NOT NULL,
    task_id INTEGER
);
CREATE INDEX IF NOT EXISTS idx_exch_host ON exchanges(host);
CREATE INDEX IF NOT EXISTS idx_exch_time ON exchanges(captured_at DESC);
CREATE TABLE IF NOT EXISTS stream_messages (
    exchange_id TEXT NOT NULL,
    seq INTEGER NOT NULL,
    ts REAL NOT NULL,
    direction TEXT NOT NULL,
    kind INTEGER NOT NULL DEFAULT 0,
    event TEXT NOT NULL DEFAULT '',
    event_id TEXT NOT NULL DEFAULT '',
    retry INTEGER NOT NULL DEFAULT 0,
    size INTEGER NOT NULL,
    payload BLOB NOT NULL,
    payload_blob TEXT NOT NULL DEFAULT '',
    truncated INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY(exchange_id,seq)
);
CREATE TRIGGER IF NOT EXISTS delete_stream_messages AFTER DELETE ON exchanges
BEGIN DELETE FROM stream_messages WHERE exchange_id=OLD.id; END;
CREATE TABLE IF NOT EXISTS import_receipts (
    operation_id INTEGER NOT NULL,
    exchange_id TEXT NOT NULL,
    PRIMARY KEY(operation_id,exchange_id)
);
CREATE VIRTUAL TABLE IF NOT EXISTS exchanges_fts USING fts5(
    id UNINDEXED, content, tokenize='trigram'
);
"""


class TrafficStore:
    def __init__(self, data_dir: str) -> None:
        self._data_dir = Path(data_dir)
        self._blob_dir = self._data_dir / "traffic_blobs"
        self._db_path = self._data_dir / "traffic.db"
        self._db: aiosqlite.Connection | None = None

    @property
    def _write_lock(self):
        locks = _LOOP_LOCKS.setdefault(asyncio.get_running_loop(), {})
        return locks.setdefault(str(self._db_path.resolve()), asyncio.Lock())

    async def open(self) -> None:
        self._data_dir.mkdir(parents=True, exist_ok=True)
        self._blob_dir.mkdir(parents=True, exist_ok=True)
        self._db = await aiosqlite.connect(str(self._db_path))
        await self._db.execute("PRAGMA auto_vacuum=INCREMENTAL")
        await self._db.execute("PRAGMA journal_mode=WAL")
        await self._db.create_function(
            "traffic_port", 1, lambda url: urlsplit(url).port or (443 if urlsplit(url).scheme == "https" else 80)
        )
        await self._db.executescript(_SCHEMA)
        async with self._db.execute("PRAGMA table_info(exchanges)") as cursor:
            columns = {row[1] for row in await cursor.fetchall()}
        if "task_id" not in columns:
            await self._db.execute("ALTER TABLE exchanges ADD COLUMN task_id INTEGER")
        for name, spec in (("stream_kind", "TEXT NOT NULL DEFAULT ''"),
                           ("stream_complete", "INTEGER NOT NULL DEFAULT 0"),
                           ("stream_error", "TEXT NOT NULL DEFAULT ''"),
                           ("stream_req_bytes", "INTEGER NOT NULL DEFAULT 0"),
                           ("stream_resp_bytes", "INTEGER NOT NULL DEFAULT 0"),
                           ("stream_dropped_messages", "INTEGER NOT NULL DEFAULT 0"),
                           ("stream_dropped_bytes", "INTEGER NOT NULL DEFAULT 0")):
            if name not in columns:
                await self._db.execute(f"ALTER TABLE exchanges ADD COLUMN {name} {spec}")
        async with self._db.execute("PRAGMA user_version") as cursor:
            version = (await cursor.fetchone())[0]
        if version < 3:
            await self._db.execute("BEGIN IMMEDIATE")
            try:
                await self._db.execute("DROP TABLE IF EXISTS exchanges_fts")
                await self._db.execute(
                    "CREATE VIRTUAL TABLE exchanges_fts USING fts5(id UNINDEXED,content,tokenize='trigram')"
                )
                async with self._db.execute(
                    "SELECT id,req_head,resp_head,req_body_ref,resp_body_ref,content_type FROM exchanges"
                ) as cur:
                    rows = await cur.fetchall()
                for ident, reqhead, resphead, reqref, respref, ct in rows:
                    req = self._resolve_ref(reqref).encode()
                    resp = self._resolve_ref(respref).encode()
                    await self._index(ident, reqhead, resphead, req, resp, ct)
                await self._db.execute("PRAGMA user_version=3")
            except BaseException:
                await self._db.rollback()
                raise
        await self._db.commit()

    async def close(self) -> None:
        if self._db:
            await self._db.close()
            self._db = None

    def _store_body(self, raw: bytes, *, force_blob=False) -> str:
        if not raw:
            return ""
        if not force_blob and len(raw) <= _BLOB_THRESHOLD:
            try:
                text = raw.decode("utf-8")
                if not text.startswith(_BLOB_PREFIX):
                    return text
            except UnicodeDecodeError:
                pass
        digest = hashlib.sha256(raw).hexdigest()
        blob_path = self._blob_dir / digest
        if not blob_path.exists():
            # Readers must never observe a partially written content-addressed blob.
            fd, temporary = tempfile.mkstemp(prefix=".blob-", dir=self._blob_dir)
            try:
                with os.fdopen(fd, "wb") as stream:
                    stream.write(raw)
                    stream.flush()
                    os.fsync(stream.fileno())
                os.replace(temporary, blob_path)
            finally:
                Path(temporary).unlink(missing_ok=True)
        return f"{_BLOB_PREFIX}{digest}"

    def _resolve_ref(self, ref: str) -> str:
        if not ref:
            return ""
        if ref.startswith(_BLOB_PREFIX):
            digest = ref[len(_BLOB_PREFIX) :]
            blob_path = self._blob_dir / digest
            if blob_path.exists():
                return blob_path.read_bytes().decode("utf-8", errors="replace")
            return ""
        return ref

    async def record(self, entry: TrafficEntry) -> str:
        assert self._db is not None
        ts = entry.captured_at.timestamp()

        async with self._write_lock:
            await self._db.execute("BEGIN IMMEDIATE")
            try:
                req_ref = self._store_body(entry.req_body)
                resp_ref = self._store_body(entry.resp_body)
                await self._db.execute(
                    "INSERT INTO exchanges "
                    "(id, host, url, method, status, content_type, req_head, resp_head, "
                    "req_body_ref, resp_body_ref, req_len, resp_len, captured_at, task_id) "
                    "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                    (
                        entry.id,
                        entry.host,
                        entry.url,
                        entry.method,
                        entry.status,
                        entry.content_type,
                        entry.req_header,
                        entry.resp_header,
                        req_ref,
                        resp_ref,
                        len(entry.req_body),
                        len(entry.resp_body),
                        ts,
                        entry.task_id,
                    ),
                )

                await self._index(
                    entry.id, entry.req_header, entry.resp_header, entry.req_body, entry.resp_body, entry.content_type
                )
                ct = entry.content_type.lower()
                kind = "websocket" if entry.status == 101 or ct == "websocket" else "sse" if "text/event-stream" in ct else ""
                if kind:
                    await self._db.execute("UPDATE exchanges SET stream_kind=? WHERE id=?", (kind, entry.id))

                await self._db.commit()
            except BaseException:
                await self._db.rollback()
                raise
        return entry.id

    async def _index(self, ident, reqhead, resphead, req, resp, content_type):
        def readable(raw, ct):
            binary = (
                ct.lower().startswith(
                    (
                        "image/",
                        "audio/",
                        "video/",
                        "font/",
                        "application/octet-stream",
                        "application/zip",
                        "application/pdf",
                        "application/gzip",
                        "application/x-",
                    )
                )
                or b"\x00" in raw[:512]
            )
            return "" if binary else raw[: 4 * 1024 * 1024].decode("utf-8", "replace")

        text = "\n".join((reqhead, readable(req, ""), resphead, readable(resp, content_type)))
        await self._db.execute("INSERT INTO exchanges_fts(id,content) VALUES(?,?)", (ident, text))

    async def search(self, *, host="", method="", status=None, path="", body_text="", task_id=None, limit=50, offset=0):
        if body_text.strip() and len(body_text.strip()) < 3:
            raise ValueError("body search keyword needs at least 3 characters")
        result = await self.query(
            host=host,
            method=method,
            status=status,
            path=path,
            body=body_text,
            task_id=task_id,
            size=limit,
            page=1,
            offset=offset,
        )
        return result["exchanges"]

    async def get(self, entry_id: str) -> dict | None:
        assert self._db is not None
        async with self._db.execute(
            "SELECT * FROM exchanges WHERE id = ?",
            (entry_id,),
        ) as cur:
            row = await cur.fetchone()
            if not row:
                return None
            cols = [d[0] for d in cur.description]
            rec = dict(zip(cols, row))

        rec["req_body"] = self._resolve_ref(rec.pop("req_body_ref"))
        rec["resp_body"] = self._resolve_ref(rec.pop("resp_body_ref"))
        rec["stream_count"] = (await self.stream_messages(entry_id, limit=1))["total"]
        if not rec["stream_kind"]:
            ct = rec["content_type"].lower()
            rec["stream_kind"] = "websocket" if rec["status"] == 101 or ct == "websocket" else "sse" if "text/event-stream" in ct else ""
        return rec

    async def record_stream_message(self, exchange_id, row):
        async with self._write_lock:
            await self._db.execute("BEGIN IMMEDIATE")
            try:
                async with self._db.execute("SELECT 1 FROM exchanges WHERE id=?", (exchange_id,)) as cursor:
                    exists = await cursor.fetchone()
                if exists:
                    await self._insert_stream_message(exchange_id, row)
                await self._db.commit()
            except BaseException:
                await self._db.rollback()
                raise

    async def _insert_stream_message(self, exchange_id, row):
        from deadfall.traffic.streams import MAX_PAYLOAD, PREVIEW, INLINE
        raw = bytes(row["payload"])[:MAX_PAYLOAD]
        digest = ""
        if len(raw) > INLINE:
            digest = self._store_body(raw, force_blob=True)[5:]
        await self._db.execute(
            "INSERT INTO stream_messages(exchange_id,seq,ts,direction,kind,event,event_id,retry,size,payload,payload_blob,truncated) "
            "VALUES(?,?,?,?,?,?,?,?,?,?,?,?)",
            (exchange_id, row["seq"], row["ts"], row["direction"], row["kind"], row.get("event", ""),
             row.get("event_id", ""), row.get("retry", 0), row["size"], raw[:PREVIEW], digest, bool(row.get("truncated"))))

    async def finish_stream(self, ident, req_bytes, resp_bytes, dropped_messages, dropped_bytes, *, complete=True, error=""):
        async with self._write_lock:
            await self._db.execute(
                "UPDATE exchanges SET stream_complete=?,stream_error=?,stream_req_bytes=?,stream_resp_bytes=?,"
                "stream_dropped_messages=?,stream_dropped_bytes=? WHERE id=?",
                (int(complete), error[:1000], req_bytes, resp_bytes, dropped_messages, dropped_bytes, ident))
            await self._db.commit()

    async def stream_messages(self, ident, *, offset=0, limit=50, preview=4096):
        import base64
        limit, offset, preview = min(200, max(1, limit)), max(0, offset), min(4096, max(1, preview))
        async with self._db.execute("SELECT count(*) FROM stream_messages WHERE exchange_id=?", (ident,)) as cursor:
            total = (await cursor.fetchone())[0]
        async with self._db.execute(
            "SELECT * FROM stream_messages WHERE exchange_id=? ORDER BY seq LIMIT ? OFFSET ?", (ident, limit, offset)
        ) as cursor:
            columns = [d[0] for d in cursor.description]
            rows = [dict(zip(columns, row)) for row in await cursor.fetchall()]
        for row in rows:
            raw = row["payload"][:preview]
            kind = row["type"] = "meta" if row["direction"] == "meta" else "binary" if row["kind"] == 2 else "text" if row["kind"] == 1 else "event"
            row["payload"] = base64.b64encode(raw).decode() if kind == "binary" else raw.decode("utf-8", "replace")
            row["encoding"] = "base64" if kind == "binary" else ""
            row["blob"] = row.pop("payload_blob")
            row["truncated"] = bool(row["truncated"])
        return {"items": rows, "total": total}

    async def body(self, entry_id: str, role: str) -> bytes | None:
        if role not in ("req", "resp"):
            raise ValueError("role must be req or resp")
        assert self._db is not None
        async with self._db.execute(
            f"SELECT {role}_body_ref FROM exchanges WHERE id=?",
            (entry_id,),
        ) as cursor:
            row = await cursor.fetchone()
        if row is None:
            return None
        ref = row[0]
        if ref.startswith(_BLOB_PREFIX):
            path = self.blob_path(ref[len(_BLOB_PREFIX) :])
            return path.read_bytes() if path.exists() else None
        return ref.encode()

    async def sse_evidence(self, ident: str):
        """Freeze stored events, including blob payloads, under _write_lock.

        The result is a reconstructed event stream, not the original wire
        encoding. Bound both input and output; disclose any capture/output loss.
        """
        from deadfall.traffic.streams import MAX_BYTES, MAX_MESSAGES, MAX_PAYLOAD
        output = bytearray()
        truncated = False
        async with self._db.execute(
            "SELECT seq,event,event_id,retry,size,payload,payload_blob,truncated FROM stream_messages "
            "WHERE exchange_id=? AND direction='s2c' ORDER BY seq LIMIT ?", (ident, MAX_MESSAGES + 1)
        ) as cursor:
            count = 0
            async for seq, event, event_id, retry, size, preview, digest, cut in cursor:
                count += 1
                if count > MAX_MESSAGES:
                    truncated = True
                    break
                raw = preview
                if digest:
                    path = self.blob_path(digest)
                    try:
                        # Refuse damaged/missing payloads instead of silently
                        # treating a preview as complete immutable evidence.
                        with path.open("rb") as source:
                            raw = source.read(MAX_PAYLOAD + 1)
                    except OSError as exc:
                        raise ValueError(f"stream payload {ident}/{seq} is unavailable") from exc
                    if len(raw) > MAX_PAYLOAD or hashlib.sha256(raw).hexdigest() != digest:
                        raise ValueError(f"stream payload {ident}/{seq} failed integrity validation")
                if not cut and len(raw) != size:
                    raise ValueError(f"stream payload {ident}/{seq} is incomplete")
                truncated |= bool(cut)
                # SSEParser already strips CR/LF from these fields. Validate
                # imported records too so metadata cannot introduce data lines.
                lines = [f": captured sequence={seq} size={size} truncated={int(bool(cut))}".encode()]
                for key, value in (("event", event), ("id", event_id)):
                    if value:
                        safe = str(value).replace("\r", "").replace("\n", "")
                        lines.append(f"{key}: {safe[:4096]}".encode("utf-8"))
                if retry:
                    lines.append(f"retry: {int(retry)}".encode())
                lines.extend(b"data: " + line for line in raw.split(b"\n"))
                record = b"\n".join(lines) + b"\n\n"
                if len(output) + len(record) > MAX_BYTES:
                    truncated = True
                    break
                output.extend(record)
        return bytes(output), truncated

    def blob_path(self, digest: str) -> Path:
        if not re.fullmatch(r"[0-9a-f]{64}", digest):
            raise ValueError("invalid blob hash")
        return self._blob_dir / digest

    async def hosts(self) -> list[dict]:
        assert self._db is not None
        results = []
        async with self._db.execute(
            "SELECT host, COUNT(*) as count FROM exchanges GROUP BY host ORDER BY host",
        ) as cur:
            async for row in cur:
                results.append({"host": row[0], "count": row[1]})
        return results

    async def delete_host(self, host):
        deleted, _ = await self.delete_matching(hosts=[host])
        return deleted

    async def gc_blobs(self) -> int:
        async with self._write_lock:
            await self._db.execute("BEGIN IMMEDIATE")
            try:
                removed = await self._gc_blobs()
                await self._db.commit()
                return removed
            except BaseException:
                await self._db.rollback()
                raise

    async def _gc_blobs(self) -> int:
        assert self._db is not None
        referenced: set[str] = set()
        for col in ("req_body_ref", "resp_body_ref"):
            async with self._db.execute(
                f"SELECT {col} FROM exchanges WHERE {col} LIKE 'blob:%'",
            ) as cur:
                async for row in cur:
                    referenced.add(row[0][len(_BLOB_PREFIX) :])
        async with self._db.execute("SELECT DISTINCT payload_blob FROM stream_messages WHERE payload_blob<>''") as cur:
            referenced.update(row[0] for row in await cur.fetchall())

        removed = 0
        for entry in self._blob_dir.iterdir():
            if entry.is_file() and entry.name not in referenced:
                entry.unlink()
                removed += 1
        return removed

    async def query(
        self,
        *,
        host="",
        method="",
        status=None,
        path="",
        q="",
        body="",
        task_id=None,
        resp_min=None,
        resp_max=None,
        sort="captured_at",
        order="desc",
        page=1,
        size=50,
        offset=None,
        exact_host=False,
        port=None,
    ):
        assert self._db is not None
        conditions, args = [], []
        for column, value, op in [
            ("host", host, "=" if exact_host else "LIKE"),
            ("method", method.upper(), "="),
            ("url", path, "LIKE"),
            ("task_id", task_id, "="),
            ("resp_len", resp_min, ">="),
            ("resp_len", resp_max, "<="),
        ]:
            if value is not None and value != "":
                conditions.append(f"{column} {op} ?")
                args.append("%" + str(value) + "%" if op == "LIKE" else value)
        if status is not None and str(status).strip():
            st = str(status).strip().lower()
            if re.fullmatch("[1-5]xx", st):
                conditions.append("status >= ? AND status < ?")
                args.extend([int(st[0]) * 100, (int(st[0]) + 1) * 100])
            elif st.isdigit():
                conditions.append("status = ?")
                args.append(int(st))
        if port is not None:
            conditions.append("traffic_port(url)=?")
            args.append(port)
        q, body = q.strip(), body.strip()
        if q:
            meta = "host LIKE ? OR url LIKE ? OR method LIKE ? OR content_type LIKE ? OR CAST(status AS TEXT) LIKE ?"
            vals = ["%" + q + "%"] * 5
            if len(q) >= 3:
                meta += " OR id IN (SELECT id FROM exchanges_fts WHERE exchanges_fts MATCH ?)"
                vals.append('"' + q.replace('"', '""') + '"')
            conditions.append("(" + meta + ")")
            args.extend(vals)
        if len(body) >= 3:
            conditions.append("id IN (SELECT id FROM exchanges_fts WHERE exchanges_fts MATCH ?)")
            args.append('"' + body.replace('"', '""') + '"')
        where = " AND ".join(conditions) or "1=1"
        sorts = {
            "ts": "captured_at",
            "time": "captured_at",
            "captured_at": "captured_at",
            "resp_len": "resp_len",
            "req_len": "req_len",
            "status": "status",
            "host": "host",
            "method": "method",
            "url": "url",
        }
        column = sorts.get(sort, "captured_at")
        direction = "ASC" if order.lower() == "asc" else "DESC"
        async with self._db.execute("SELECT count(*) FROM exchanges") as cursor:
            count = (await cursor.fetchone())[0]
        async with self._db.execute(f"SELECT count(*) FROM exchanges WHERE {where}", args) as cursor:
            total = (await cursor.fetchone())[0]
        async with self._db.execute(
            f"SELECT id,host,url,method,status,content_type,req_len,resp_len,captured_at,task_id FROM exchanges WHERE {where} ORDER BY {column} {direction},id DESC LIMIT ? OFFSET ?",
            [*args, size, max(0, offset if offset is not None else (page - 1) * size)],
        ) as cursor:
            columns = [d[0] for d in cursor.description]
            rows = [dict(zip(columns, row)) for row in await cursor.fetchall()]
        for row in rows:
            from datetime import datetime, timezone

            row["ts"] = datetime.fromtimestamp(row["captured_at"], timezone.utc).isoformat()
        return {"count": count, "total": total, "page": page, "size": size, "exchanges": rows}

    async def delete_matching(self, *, host=None, hosts=None, all_entries=False, task_id=None):
        assert self._db is not None
        if task_id is not None:
            where, args = "task_id=?", [task_id]
        elif all_entries:
            where, args = "1=1", []
        elif hosts:
            where, args = "host IN (" + ",".join("?" for _ in hosts) + ")", hosts
        elif host:
            where, args = "host LIKE ?", ["%" + host + "%"]
        else:
            return 0, 0
        async with self._write_lock:
            await self._db.execute("BEGIN IMMEDIATE")
            try:
                async with self._db.execute(f"SELECT count(*) FROM exchanges WHERE {where}", args) as cursor:
                    count = (await cursor.fetchone())[0]
                await self._db.execute(
                    f"DELETE FROM exchanges_fts WHERE id IN (SELECT id FROM exchanges WHERE {where})", args
                )
                await self._db.execute(f"DELETE FROM exchanges WHERE {where}", args)
                await self._db.commit()
            except BaseException:
                await self._db.rollback()
                raise
            # Deletion is durable before collecting blobs. Reserve the writer
            # while scanning so a separate recorder cannot publish an as-yet
            # unreferenced blob between this scan and unlink.
            await self._db.execute("BEGIN IMMEDIATE")
            try:
                reclaimed = await self._gc_blobs_bytes()
                await self._db.commit()
            except BaseException:
                await self._db.rollback()
                raise
            before = sum(p.stat().st_size for p in self._data_dir.glob("traffic.db*") if p.is_file())
            await self._db.execute("INSERT INTO exchanges_fts(exchanges_fts) VALUES('optimize')")
            await self._db.commit()
            if all_entries:
                await self._db.execute("PRAGMA auto_vacuum=INCREMENTAL")
                await self._db.execute("VACUUM")
            else:
                async with self._db.execute("PRAGMA incremental_vacuum(8192)") as cursor:
                    await cursor.fetchall()
            async with self._db.execute("PRAGMA wal_checkpoint(TRUNCATE)") as cursor:
                await cursor.fetchall()
            after = sum(p.stat().st_size for p in self._data_dir.glob("traffic.db*") if p.is_file())
            reclaimed += max(0, before - after)
        return count, reclaimed

    async def _gc_blobs_bytes(self):
        before = sum(p.stat().st_size for p in self._blob_dir.iterdir() if p.is_file())
        await self._gc_blobs()
        after = sum(p.stat().st_size for p in self._blob_dir.iterdir() if p.is_file())
        return max(0, before - after)
