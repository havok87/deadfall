from __future__ import annotations

import base64
from datetime import datetime, timezone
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


async def export_traffic(data_dir: Path, payload: Path, hosts: list[str]) -> int:
    """Translate the Python SQLite storage into the native portable traffic subset."""
    database = data_dir / "traffic.db"
    if not hosts or not database.is_file():
        return 0
    destination = payload / "traffic"
    (destination / "blobs").mkdir(parents=True, exist_ok=True)
    exchanges, blobs = [], set()
    async with aiosqlite.connect(database) as conn:
        conn.row_factory = aiosqlite.Row
        await conn.execute("BEGIN")
        async with conn.execute(
            "SELECT * FROM exchanges WHERE host IN (" + ",".join("?" for _ in hosts) + ") ORDER BY captured_at,id", hosts
        ) as cursor:
            async for row in cursor:
                item = {name: row[name] for name in ("id", "host", "method", "url", "status", "content_type", "req_len", "resp_len", "req_head", "resp_head")}
                item.update(ts=int(row["captured_at"]), url_template=row["url"])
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
    (destination / "traffic.json").write_text(json.dumps({"version": 1, "exchanges": exchanges, "blobs": sorted(blobs)}))
    return len(exchanges)


async def install_traffic(data_dir: Path, payload: Path) -> None:
    source = payload / "traffic" / "traffic.json"
    if not source.is_file():
        return
    data = json.loads(source.read_text())
    if data.get("version") != 1:
        raise ValueError("unsupported traffic archive version")
    bodies = {}
    for digest in data.get("blobs") or []:
        if len(digest) != 64 or any(c not in "0123456789abcdef" for c in digest):
            raise ValueError("invalid archived traffic blob")
        content = (source.parent / "blobs" / (digest + ".bin")).read_bytes()
        if hashlib.sha256(content).hexdigest() != digest:
            raise ValueError("traffic blob checksum mismatch")
        bodies[digest] = content
    from deadfall.traffic.store import TrafficStore
    from deadfall.traffic.proxy import TrafficEntry

    store = TrafficStore(str(data_dir))
    await store.open()
    try:
        for item in data.get("exchanges") or []:
            if await store.get(item["id"]):
                continue
            resolved = {}
            for side in ("req", "resp"):
                if digest := item.get(side + "_blob"):
                    if digest not in bodies:
                        raise ValueError("archive traffic body is missing")
                    resolved[side] = bodies[digest]
                else:
                    resolved[side] = base64.b64decode(item.get(side + "_body") or "", validate=True)
                if len(resolved[side]) != item[side + "_len"]:
                    raise ValueError("archive traffic length mismatch")
            await store.record(TrafficEntry(
                id=item["id"], host=item["host"], url=item["url"], method=item["method"],
                status=item["status"], content_type=item.get("content_type", ""),
                req_header=item.get("req_head", ""), resp_header=item.get("resp_head", ""),
                req_body=resolved["req"], resp_body=resolved["resp"],
                captured_at=datetime.fromtimestamp(item["ts"], timezone.utc),
            ))
    finally:
        await store.close()
