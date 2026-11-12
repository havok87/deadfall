from __future__ import annotations

import asyncio
import hashlib
import logging
import re
from pathlib import Path

import aiosqlite

from deadfall.traffic.proxy import TrafficEntry

log = logging.getLogger("deadfall.traffic.store")

_BLOB_THRESHOLD = 256 * 1024
_BLOB_PREFIX = "blob:"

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
CREATE VIRTUAL TABLE IF NOT EXISTS exchanges_fts USING fts5(
    id, url, req_body, resp_body
);
"""


class TrafficStore:
    def __init__(self, data_dir: str) -> None:
        self._data_dir = Path(data_dir)
        self._blob_dir = self._data_dir / "traffic_blobs"
        self._db_path = self._data_dir / "traffic.db"
        self._db: aiosqlite.Connection | None = None
        self._write_lock = asyncio.Lock()

    async def open(self) -> None:
        self._data_dir.mkdir(parents=True, exist_ok=True)
        self._blob_dir.mkdir(parents=True, exist_ok=True)
        self._db = await aiosqlite.connect(str(self._db_path))
        await self._db.execute("PRAGMA journal_mode=WAL")
        await self._db.executescript(_SCHEMA)
        async with self._db.execute("PRAGMA table_info(exchanges)") as cursor:
            columns = {row[1] for row in await cursor.fetchall()}
        if "task_id" not in columns:
            await self._db.execute("ALTER TABLE exchanges ADD COLUMN task_id INTEGER")
        async with self._db.execute("PRAGMA user_version") as cursor:
            version = (await cursor.fetchone())[0]
        if version < 2:
            await self._db.execute("BEGIN IMMEDIATE")
            try:
                await self._db.execute("DROP TABLE IF EXISTS exchanges_fts")
                await self._db.execute("CREATE VIRTUAL TABLE exchanges_fts USING fts5(id,url,req_body,resp_body)")
                await self._db.execute(
                    "INSERT INTO exchanges_fts(id,url,req_body,resp_body) "
                    "SELECT id,url,CASE WHEN req_body_ref LIKE 'blob:%' THEN '' ELSE req_body_ref END,"
                    "CASE WHEN resp_body_ref LIKE 'blob:%' THEN '' ELSE resp_body_ref END FROM exchanges"
                )
                await self._db.execute("PRAGMA user_version=2")
            except BaseException:
                await self._db.rollback()
                raise
        await self._db.commit()

    async def close(self) -> None:
        if self._db:
            await self._db.close()
            self._db = None

    def _store_body(self, raw: bytes) -> str:
        if not raw:
            return ""
        if len(raw) <= _BLOB_THRESHOLD:
            try:
                text = raw.decode("utf-8")
                if not text.startswith(_BLOB_PREFIX):
                    return text
            except UnicodeDecodeError:
                pass
        digest = hashlib.sha256(raw).hexdigest()
        blob_path = self._blob_dir / digest
        if not blob_path.exists():
            blob_path.write_bytes(raw)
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
        req_ref = self._store_body(entry.req_body)
        resp_ref = self._store_body(entry.resp_body)
        ts = entry.captured_at.timestamp()

        async with self._write_lock:
            await self._db.execute("BEGIN IMMEDIATE")
            try:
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

                req_text = req_ref if not req_ref.startswith(_BLOB_PREFIX) else ""
                resp_text = resp_ref if not resp_ref.startswith(_BLOB_PREFIX) else ""
                await self._db.execute(
                    "INSERT INTO exchanges_fts (id, url, req_body, resp_body) VALUES (?, ?, ?, ?)",
                    (entry.id, entry.url, req_text, resp_text),
                )

                await self._db.commit()
            except BaseException:
                await self._db.rollback()
                raise
        return entry.id

    async def search(
        self,
        *,
        host: str = "",
        method: str = "",
        status: int | None = None,
        path: str = "",
        body_text: str = "",
        task_id: int | None = None,
        limit: int = 50,
        offset: int = 0,
    ) -> list[dict]:
        assert self._db is not None

        if body_text:
            fts_ids = set()
            async with self._db.execute(
                "SELECT id FROM exchanges_fts WHERE exchanges_fts MATCH ?",
                (body_text,),
            ) as cur:
                async for row in cur:
                    fts_ids.add(row[0])
            if not fts_ids:
                return []

        conditions: list[str] = []
        params: list = []
        if host:
            conditions.append("host LIKE ?")
            params.append(f"%{host}%")
        if method:
            conditions.append("method = ?")
            params.append(method.upper())
        if status is not None:
            conditions.append("status = ?")
            params.append(status)
        if path:
            conditions.append("url LIKE ?")
            params.append(f"%{path}%")
        if task_id is not None:
            conditions.append("task_id = ?")
            params.append(task_id)
        if body_text:
            placeholders = ",".join("?" for _ in fts_ids)
            conditions.append(f"id IN ({placeholders})")
            params.extend(fts_ids)

        where = ("WHERE " + " AND ".join(conditions)) if conditions else ""
        sql = (
            f"SELECT id, host, url, method, status, content_type, "
            f"req_len, resp_len, captured_at, task_id "
            f"FROM exchanges {where} ORDER BY captured_at DESC LIMIT ? OFFSET ?"
        )
        params.extend([limit, offset])

        results = []
        async with self._db.execute(sql, params) as cur:
            async for row in cur:
                results.append(
                    {
                        "id": row[0],
                        "host": row[1],
                        "url": row[2],
                        "method": row[3],
                        "status": row[4],
                        "content_type": row[5],
                        "req_len": row[6],
                        "resp_len": row[7],
                        "captured_at": row[8],
                        "task_id": row[9],
                    }
                )
        return results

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
        return rec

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

    async def delete_host(self, host: str) -> int:
        assert self._db is not None
        async with self._db.execute(
            "SELECT COUNT(*) FROM exchanges WHERE host = ?",
            (host,),
        ) as cur:
            row = await cur.fetchone()
            count = row[0] if row else 0
        if not count:
            return 0
        await self._db.execute("DELETE FROM exchanges WHERE host = ?", (host,))
        await self._db.execute("DELETE FROM exchanges_fts")
        await self._db.execute(
            "INSERT INTO exchanges_fts(id, url, req_body, resp_body) "
            "SELECT id, url, "
            "CASE WHEN req_body_ref NOT LIKE 'blob:%' THEN req_body_ref ELSE '' END, "
            "CASE WHEN resp_body_ref NOT LIKE 'blob:%' THEN resp_body_ref ELSE '' END "
            "FROM exchanges"
        )
        await self._db.commit()
        return count

    async def gc_blobs(self) -> int:
        assert self._db is not None
        referenced: set[str] = set()
        for col in ("req_body_ref", "resp_body_ref"):
            async with self._db.execute(
                f"SELECT {col} FROM exchanges WHERE {col} LIKE 'blob:%'",
            ) as cur:
                async for row in cur:
                    referenced.add(row[0][len(_BLOB_PREFIX) :])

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
    ):
        assert self._db is not None
        conditions, args = [], []
        for column, value, op in [
            ("host", host, "LIKE"),
            ("method", method.upper(), "="),
            ("status", status, "="),
            ("url", path, "LIKE"),
            ("task_id", task_id, "="),
            ("resp_len", resp_min, ">="),
            ("resp_len", resp_max, "<="),
        ]:
            if value is not None and value != "":
                conditions.append(f"{column} {op} ?")
                args.append("%" + str(value) + "%" if op == "LIKE" else value)
        if q or body:
            # Quoted FTS terms keep user text from becoming FTS syntax/operators.
            term = '"' + (body or q).replace('"', '""') + '"'
            conditions.append("id IN (SELECT id FROM exchanges_fts WHERE exchanges_fts MATCH ?)")
            args.append(term)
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
            f"SELECT id,host,url,method,status,content_type,req_len,resp_len,captured_at,task_id FROM exchanges WHERE {where} ORDER BY {column} {direction},id LIMIT ? OFFSET ?",
            [*args, size, (page - 1) * size],
        ) as cursor:
            columns = [d[0] for d in cursor.description]
            rows = [dict(zip(columns, row)) for row in await cursor.fetchall()]
        for row in rows:
            from datetime import datetime, timezone

            row["ts"] = datetime.fromtimestamp(row["captured_at"], timezone.utc).isoformat()
        return {"count": count, "total": total, "page": page, "size": size, "exchanges": rows}

    async def delete_matching(self, *, host=None, hosts=None, all_entries=False):
        assert self._db is not None
        if all_entries:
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
            async with self._db.execute("SELECT req_body_ref,resp_body_ref FROM exchanges") as cursor:
                live = {value[5:] for row in await cursor.fetchall() for value in row if value.startswith("blob:")}
            reclaimed = 0
            for path in self._blob_dir.iterdir():
                if path.name not in live and path.is_file():
                    reclaimed += path.stat().st_size
                    path.unlink()
        return count, reclaimed
