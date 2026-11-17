from __future__ import annotations

import hashlib
import logging

from deadfall.db.connection import pool
from deadfall.evidence.identity import normalize_snapshot, snapshot_id

log = logging.getLogger("deadfall.evidence")
EVIDENCE_LOCK_KEY = 7337741004
ROLES = {"baseline", "proof", "verification", "supporting"}


def normalize_traffic_refs(refs):
    if not isinstance(refs, (list, tuple)):
        raise ValueError("traffic_refs must be an array")
    result, seen = [], set()
    for ref in refs:
        if not isinstance(ref, dict):
            raise ValueError("traffic reference must be an object")
        ident = str(ref.get("traffic_id") or "").strip()
        role = ref.get("role") or "supporting"
        if not ident:
            raise ValueError("traffic_id must not be empty")
        if role not in ROLES:
            raise ValueError("invalid traffic role")
        if ident not in seen:
            seen.add(ident)
            result.append({"traffic_id": ident, "role": role, "note": str(ref.get("note") or "")})
    return result


async def prepare_traffic_evidence(refs):
    """Freeze verified IDs and bodies before SQL registration; never invent evidence."""
    from deadfall.server.routes_traffic import _get_store
    from deadfall.evidence.store import EvidenceStore

    refs = normalize_traffic_refs(refs)
    if not refs:
        return []
    traffic = _get_store()
    evidence = EvidenceStore(traffic._data_dir)
    prepared = []
    # Traffic deletion/record replacement shares this lock, so metadata and bodies
    # are read from the same exchange even when a host is cleared concurrently.
    async with traffic._write_lock:
        for ref in refs:
            ident = ref["traffic_id"]
            row = await traffic.get(ident)
            if row is None:
                raise ValueError(f"traffic record {ident} not found; finding was not registered")
            req, resp = await traffic.body(ident, "req"), await traffic.body(ident, "resp")
            if req is None or resp is None:
                raise ValueError(f"traffic body {ident} is no longer available; finding was not registered")
            resp_head = row["resp_head"]
            if row.get("stream_kind") == "sse" and (row.get("stream_count") or row.get("stream_error")):
                resp, truncated = await traffic.sse_evidence(ident)
                # Captured messages have already been decompressed and parsed.
                # Preserve their provenance without presenting synthetic framing
                # as the original compressed/chunked HTTP response.
                resp_head = "\n".join(
                    line for line in resp_head.splitlines()
                    if line.partition(":")[0].strip().lower()
                    not in {"content-encoding", "content-length", "transfer-encoding"}
                )
                truncated |= bool(row.get("stream_dropped_messages") or row.get("stream_dropped_bytes")
                                  or row.get("stream_error"))
                resp_head += (
                    "\nX-Deadfall-Evidence-Format: reconstructed-sse"
                    f"\nX-Deadfall-Stream-Complete: {int(bool(row.get('stream_complete')))}"
                    f"\nX-Deadfall-Stream-Truncated: {int(truncated)}"
                )
            snapshot = normalize_snapshot(
                {
                    "source_traffic_id": ident,
                    "captured_at": int(row["captured_at"]),
                    "url": row["url"],
                    "method": row["method"],
                    "status": row["status"],
                    "content_type": row["content_type"],
                    "req_head": row["req_head"],
                    "resp_head": resp_head,
                    "req_hash": await evidence.store_blob(req),
                    "resp_hash": await evidence.store_blob(resp),
                    "req_len": len(req),
                    "resp_len": len(resp),
                }
            )
            snapshot["id"] = snapshot_id(snapshot)
            prepared.append({"ref": ref, "snapshot": snapshot})
    return prepared


async def persist_prepared_evidence(connection, finding_id, prepared):
    """Join the caller's transaction: any binding failure rolls back the finding."""
    position = await connection.fetchval(
        "SELECT coalesce(max(position),-1)+1 FROM finding_traffic_bindings WHERE finding_id=$1", finding_id
    )
    changed = False
    for item in prepared:
        snapshot, ref = item["snapshot"], item["ref"]
        await connection.execute(
            "INSERT INTO traffic_evidence_snapshots "
            "(id,source_traffic_id,captured_at,url,method,status,content_type,req_head,resp_head,req_hash,resp_hash,req_len,resp_len) "
            "VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13) ON CONFLICT(id) DO UPDATE SET unreferenced_at=NULL",
            *(
                snapshot[key]
                for key in (
                    "id",
                    "source_traffic_id",
                    "captured_at",
                    "url",
                    "method",
                    "status",
                    "content_type",
                    "req_head",
                    "resp_head",
                    "req_hash",
                    "resp_hash",
                    "req_len",
                    "resp_len",
                )
            ),
        )
        added = await connection.fetchval(
            "INSERT INTO finding_traffic_bindings(finding_id,snapshot_id,role,note,position) VALUES($1,$2,$3,$4,$5) "
            "ON CONFLICT(finding_id,snapshot_id) DO NOTHING RETURNING id",
            finding_id,
            snapshot["id"],
            ref["role"],
            ref["note"],
            position,
        )
        if added:
            position += 1
            changed = True
    if changed:
        await connection.execute("UPDATE findings SET evidence_version=evidence_version+1 WHERE id=$1", finding_id)


async def capture_traffic_snapshot(
    source_traffic_id: str,
    url: str,
    method: str,
    status: int,
    content_type: str,
    req_head: str,
    resp_head: str,
    req_body: bytes,
    resp_body: bytes,
    captured_at: int,
) -> str:
    values = normalize_snapshot(
        {
            "source_traffic_id": source_traffic_id,
            "captured_at": captured_at,
            "url": url,
            "method": method,
            "status": status,
            "content_type": content_type,
            "req_head": req_head,
            "resp_head": resp_head,
            "req_hash": hashlib.sha256(req_body).hexdigest(),
            "resp_hash": hashlib.sha256(resp_body).hexdigest(),
            "req_len": len(req_body),
            "resp_len": len(resp_body),
        }
    )
    ident = snapshot_id(values)
    # Persist the bodies to the evidence blob store, keyed by the same hashes the
    # row records, so "View message" can resolve them (the explicit-refs path in
    # prepare_traffic_evidence does the same; omitting it here left dangling hashes).
    from deadfall.server.routes_traffic import _get_store
    from deadfall.evidence.store import EvidenceStore

    evidence = EvidenceStore(_get_store()._data_dir)
    async with pool().acquire() as conn, conn.transaction():
        await conn.execute("SELECT pg_advisory_xact_lock($1)", EVIDENCE_LOCK_KEY)
        await evidence.store_blob(req_body)
        await evidence.store_blob(resp_body)
        await conn.execute(
        "INSERT INTO traffic_evidence_snapshots "
        "(id, source_traffic_id, captured_at, url, method, status, content_type, "
        "req_head, resp_head, req_hash, resp_hash, req_len, resp_len) "
        "VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13) ON CONFLICT(id) DO NOTHING",
        ident,
        values["source_traffic_id"],
        captured_at,
        values["url"],
        values["method"],
        status,
        values["content_type"],
        values["req_head"],
        values["resp_head"],
        values["req_hash"],
        values["resp_hash"],
        len(req_body),
        len(resp_body),
    )
    return ident


async def bind_traffic_to_finding(
    finding_id: int,
    snapshot_id: str,
    role: str = "supporting",
    note: str = "",
) -> None:
    from deadfall.db.lifecycle import lock_finding

    if role not in ROLES:
        raise ValueError("invalid traffic role")
    async with pool().acquire() as conn, conn.transaction():
        await conn.execute("SELECT pg_advisory_xact_lock($1)", EVIDENCE_LOCK_KEY)
        await lock_finding(conn, finding_id)
        max_pos = await conn.fetchval(
            "SELECT COALESCE(MAX(position), -1) FROM finding_traffic_bindings WHERE finding_id = $1",
            finding_id,
        )
        added = await conn.fetchval(
            "INSERT INTO finding_traffic_bindings (finding_id, snapshot_id, role, note, position) "
            "VALUES ($1, $2, $3, $4, $5) ON CONFLICT (finding_id, snapshot_id) DO NOTHING RETURNING id",
            finding_id, snapshot_id, role, note, max_pos + 1,
        )
        if added:
            await conn.execute("UPDATE findings SET evidence_version=evidence_version+1 WHERE id=$1", finding_id)
        await conn.execute("UPDATE traffic_evidence_snapshots SET unreferenced_at=NULL WHERE id=$1", snapshot_id)


async def gc_unreferenced_snapshots(max_age_hours: int = 24) -> int:
    async with pool().acquire() as conn, conn.transaction():
        await conn.execute("SELECT pg_advisory_xact_lock($1)", EVIDENCE_LOCK_KEY)
        await conn.execute(
            "UPDATE traffic_evidence_snapshots SET unreferenced_at=now() "
            "WHERE unreferenced_at IS NULL AND NOT EXISTS "
            "(SELECT 1 FROM finding_traffic_bindings b WHERE b.snapshot_id=traffic_evidence_snapshots.id)"
        )
        result = await conn.execute(
            "DELETE FROM traffic_evidence_snapshots WHERE unreferenced_at IS NOT NULL "
            "AND unreferenced_at < now() - interval '1 hour' * $1 AND NOT EXISTS "
            "(SELECT 1 FROM finding_traffic_bindings b WHERE b.snapshot_id=traffic_evidence_snapshots.id)",
            max_age_hours,
        )
    return int(result.split()[-1]) if result else 0
