from __future__ import annotations

import base64
import hashlib
import json
from pathlib import Path

import aiosqlite

from deadfall.server.archive_codec import evidence_path


async def export_evidence(data_dir: Path, payload: Path, snapshots: list[dict]) -> None:
    from deadfall.evidence.store import EvidenceStore

    store = EvidenceStore(data_dir)
    for snapshot in snapshots:
        for side in ("req", "resp"):
            digest = snapshot[side + "_hash"]
            content = await store.get_blob(digest)
            if content is None or len(content) != snapshot[side + "_len"]:
                raise ValueError("finding evidence body is missing or truncated")
            if hashlib.sha256(content).hexdigest() != digest:
                raise ValueError("finding evidence checksum mismatch")
            destination = evidence_path(payload / "evidence", digest)
            destination.parent.mkdir(parents=True, exist_ok=True)
            destination.write_bytes(content)


async def install_evidence(data_dir: Path, payload: Path, snapshots: list[dict]) -> None:
    from deadfall.evidence.store import EvidenceStore

    store = EvidenceStore(data_dir)
    for snapshot in snapshots:
        for side in ("req", "resp"):
            digest = snapshot[side + "_hash"]
            source = evidence_path(payload / "evidence", digest)
            if not source.is_file():
                raise ValueError("archive evidence body is missing")
            content = source.read_bytes()
            if len(content) != snapshot[side + "_len"] or hashlib.sha256(content).hexdigest() != digest:
                raise ValueError("archive evidence checksum mismatch")
            await store.store_blob(content)


async def export_traffic(data_dir: Path, payload: Path, hosts: list[str], task_id=None) -> int:
    """Translate the Python SQLite storage into the native portable traffic subset."""
    database = data_dir / "traffic.db"
    if (not hosts and task_id is None) or not database.is_file():
        return 0
    destination = payload / "traffic"
    (destination / "blobs").mkdir(parents=True, exist_ok=True)
    exchanges, blobs, messages = [], set(), []
    async with aiosqlite.connect(database) as conn:
        conn.row_factory = aiosqlite.Row
        await conn.execute("BEGIN")
        async with conn.execute(
            "SELECT * FROM exchanges WHERE task_id=? OR host IN (" + ",".join("?" for _ in hosts) + ") ORDER BY captured_at,id", [task_id, *hosts]
        ) as cursor:
            async for row in cursor:
                item = {name: row[name] for name in ("id", "host", "method", "url", "status", "content_type", "req_len", "resp_len", "req_head", "resp_head")}
                item.update(ts=row["captured_at"], url_template=row["url"], task_id=row["task_id"])
                for side in ("req", "resp"):
                    reference = row[side + "_body_ref"]
                    if reference.startswith("blob:"):
                        digest = reference[5:]
                        content = (data_dir / "traffic_blobs" / digest).read_bytes()
                        if hashlib.sha256(content).hexdigest() != digest:
                            raise ValueError("traffic blob checksum mismatch")
                        (destination / "blobs" / (digest + ".bin")).write_bytes(content)
                        item[side + "_blob"] = digest
                        blobs.add(digest)
                    elif reference:
                        item[side + "_body"] = base64.b64encode(reference.encode()).decode()
                exchanges.append(item)
                item.update({key: row[key] for key in row.keys() if key.startswith("stream_")})
        async with conn.execute("SELECT name FROM sqlite_master WHERE type='table' AND name='stream_messages'") as cursor:
            has_streams = await cursor.fetchone()
        if has_streams:
            for item in exchanges:
                async with conn.execute("SELECT * FROM stream_messages WHERE exchange_id=? ORDER BY seq", (item["id"],)) as cursor:
                    async for row in cursor:
                        message = dict(row)
                        message["payload"] = base64.b64encode(message["payload"]).decode()
                        digest = message["payload_blob"]
                        if digest and digest not in blobs:
                            content = (data_dir / "traffic_blobs" / digest).read_bytes()
                            if hashlib.sha256(content).hexdigest() != digest:
                                raise ValueError("stream blob checksum mismatch")
                            (destination / "blobs" / (digest + ".bin")).write_bytes(content)
                            blobs.add(digest)
                        messages.append(message)
    (destination / "traffic.json").write_text(json.dumps({"version": 1, "exchanges": exchanges,
                                                        "stream_messages": messages, "blobs": sorted(blobs)}))
    return len(exchanges)


async def install_traffic(data_dir: Path, payload: Path, operation_id=None) -> None:
    from deadfall.traffic.importer import install
    source = payload / "traffic" / "traffic.json"
    if source.is_file():
        await install(data_dir, source, operation_id=operation_id)
