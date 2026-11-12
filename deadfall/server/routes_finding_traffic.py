from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.responses import Response

from deadfall.db.connection import pool
from deadfall.db.records import insert
from deadfall.evidence.store import EvidenceStore
from deadfall.evidence.identity import normalize_snapshot, snapshot_id
from deadfall.server.auth import require_auth
from deadfall.server.routes_explorations import finding
from deadfall.server.routes_traffic import _get_store

async def finding_access(request: Request, ident: int, context_task: str = ""):
    row = await finding(ident)
    if not context_task:
        return
    try:
        task_id = int(context_task)
    except ValueError:
        raise HTTPException(404, "context task not found")
    task = await pool().fetchrow("SELECT id FROM tasks WHERE id=$1 AND deleted_at IS NULL", task_id)
    if not task:
        raise HTTPException(404, "context task not found")
    if row["task_id"] == task_id:
        return
    allowed = await pool().fetchval(
        "SELECT 1 FROM task_relations r JOIN tasks t ON t.id=r.source_task_id "
        "WHERE r.task_id=$1 AND r.source_task_id=$2 AND t.deleted_at IS NULL",
        task_id, row["task_id"],
    )
    if not allowed:
        raise HTTPException(404, "finding not available in task context")
    if request.method not in ("GET", "HEAD"):
        raise HTTPException(403, "inherited findings are read-only; modify them in the source task")


router = APIRouter(
    prefix="/api/exploration/findings", tags=["finding evidence"],
    dependencies=[Depends(require_auth), Depends(finding_access)],
)
ROLES = {"baseline", "proof", "verification", "supporting"}


def binding_dto(row):
    keys = (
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
    snapshot = {key: row[key] for key in keys if key in row}
    snapshot["id"] = row["snapshot_id"]
    return {
        **{key: row[key] for key in ("role", "note", "position", "created_at", "snapshot_id")},
        "id": str(row["id"]),
        "finding_id": str(row["finding_id"]),
        "snapshot": snapshot,
    }


async def locked(conn, ident, version=None):
    row = await conn.fetchrow("SELECT * FROM findings WHERE id=$1 FOR UPDATE", ident)
    if not row:
        raise HTTPException(404, "finding not found")
    if version is not None and int(version) != row["evidence_version"]:
        raise HTTPException(409, "evidence version changed; reload before editing")
    return row


async def binding(ident, bid):
    row = await pool().fetchrow(
        "SELECT b.*,s.source_traffic_id,s.captured_at,s.url,s.method,s.status,s.content_type,s.req_head,s.resp_head,s.req_hash,s.resp_hash,s.req_len,s.resp_len FROM finding_traffic_bindings b JOIN traffic_evidence_snapshots s ON s.id=b.snapshot_id WHERE b.id=$1 AND b.finding_id=$2",
        bid,
        ident,
    )
    if not row:
        raise HTTPException(404, "binding not found")
    return dict(row)


@router.get("/{ident}/traffic")
async def traffic(ident: int):
    row = await finding(ident)
    bindings = await pool().fetch(
        "SELECT b.*,s.source_traffic_id,s.url,s.method,s.status,s.content_type,s.captured_at,s.req_len,s.resp_len,s.req_hash,s.resp_hash FROM finding_traffic_bindings b JOIN traffic_evidence_snapshots s ON s.id=b.snapshot_id WHERE b.finding_id=$1 ORDER BY b.position,b.id",
        ident,
    )
    return {
        "finding_id": str(ident),
        "report_version": row["report_evidence_version"],
        "version": row["evidence_version"],
        "report_evidence_version": row["report_evidence_version"],
        "report_stale": row["report_evidence_version"] < row["evidence_version"],
        "bindings": [binding_dto(r) for r in bindings],
    }


@router.post("/{ident}/traffic")
async def attach(ident: int, body: dict, request: Request):
    refs = body.get("traffic_refs", [])
    if not refs:
        raise HTTPException(400, "no traffic selected")
    snapshots = []
    store = _get_store()
    evidence = EvidenceStore(request.app.state.data_dir)
    for ref in refs:
        traffic_id = str(ref.get("traffic_id") or ref.get("id") or "")
        role = ref.get("role") or "supporting"
        if role not in ROLES:
            raise HTTPException(400, "invalid traffic role")
        row = await store.get(traffic_id)
        if not row:
            raise HTTPException(400, f"traffic record {traffic_id} not found")
        req = await store.body(traffic_id, "req")
        resp = await store.body(traffic_id, "resp")
        if req is None or resp is None:
            raise HTTPException(409, "traffic body is no longer available")
        snapshots.append(
            (
                ref,
                role,
                {
                    "source_traffic_id": traffic_id,
                    "captured_at": int(row["captured_at"]),
                    "url": row["url"],
                    "method": row["method"],
                    "status": row["status"],
                    "content_type": row["content_type"],
                    "req_head": row["req_head"],
                    "resp_head": row["resp_head"],
                    "req_hash": await evidence.store_blob(req),
                    "resp_hash": await evidence.store_blob(resp),
                    "req_len": len(req),
                    "resp_len": len(resp),
                },
            )
        )
        snapshot = normalize_snapshot(snapshots[-1][2])
        snapshot["id"] = snapshot_id(snapshot)
        snapshots[-1] = (ref, role, snapshot)
    async with pool().acquire() as conn, conn.transaction():
        await locked(conn, ident, body.get("version"))
        position = await conn.fetchval(
            "SELECT coalesce(max(position),-1)+1 FROM finding_traffic_bindings WHERE finding_id=$1", ident
        )
        changed = False
        for ref, role, snapshot in snapshots:
            if await conn.fetchval(
                "SELECT b.id FROM finding_traffic_bindings b JOIN traffic_evidence_snapshots s ON s.id=b.snapshot_id WHERE b.finding_id=$1 AND s.source_traffic_id=$2",
                ident,
                snapshot["source_traffic_id"],
            ):
                continue
            await conn.execute(
                "INSERT INTO traffic_evidence_snapshots "
                "(id,source_traffic_id,captured_at,url,method,status,content_type,req_head,resp_head,"
                "req_hash,resp_hash,req_len,resp_len) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13) "
                "ON CONFLICT(id) DO UPDATE SET unreferenced_at=NULL",
                *(snapshot[key] for key in (
                    "id", "source_traffic_id", "captured_at", "url", "method", "status", "content_type",
                    "req_head", "resp_head", "req_hash", "resp_hash", "req_len", "resp_len",
                )),
            )
            await insert(
                "finding_traffic_bindings",
                {
                    "finding_id": ident,
                    "snapshot_id": snapshot["id"],
                    "role": role,
                    "note": ref.get("note", ""),
                    "position": position,
                },
                connection=conn,
            )
            position += 1
            changed = True
        if changed:
            await conn.execute("UPDATE findings SET evidence_version=evidence_version+1 WHERE id=$1", ident)
    return await traffic(ident)


@router.put("/{ident}/traffic/order")
async def reorder(ident: int, body: dict):
    if "version" not in body or "binding_ids" not in body:
        raise HTTPException(400, "version and binding_ids required")
    ids = [int(i) for i in body.get("binding_ids", [])]
    async with pool().acquire() as conn, conn.transaction():
        await locked(conn, ident, body.get("version"))
        current = await conn.fetch("SELECT id FROM finding_traffic_bindings WHERE finding_id=$1", ident)
        if len(ids) != len(set(ids)) or set(ids) != {r["id"] for r in current}:
            raise HTTPException(400, "binding_ids must contain every binding exactly once")
        for position, bid in enumerate(ids):
            await conn.execute("UPDATE finding_traffic_bindings SET position=$2 WHERE id=$1", bid, position)
        await conn.execute("UPDATE findings SET evidence_version=evidence_version+1 WHERE id=$1", ident)
    return await traffic(ident)


@router.patch("/{ident}/traffic/{bid}")
async def edit(ident: int, bid: int, body: dict):
    if "version" not in body:
        raise HTTPException(400, "version required")
    async with pool().acquire() as conn, conn.transaction():
        await locked(conn, ident, body.get("version"))
        current = await binding(ident, bid)
        role = body.get("role", current["role"])
        if role not in ROLES:
            raise HTTPException(400, "invalid role")
        await conn.execute(
            "UPDATE finding_traffic_bindings SET role=$3,note=$4 WHERE id=$1 AND finding_id=$2",
            bid,
            ident,
            role,
            body.get("note", current["note"]),
        )
        await conn.execute("UPDATE findings SET evidence_version=evidence_version+1 WHERE id=$1", ident)
    return await traffic(ident)


@router.delete("/{ident}/traffic/{bid}")
async def detach(ident: int, bid: int, body: dict | None = None, version: int | None = None):
    version = (body or {}).get("version", version)
    if version is None:
        raise HTTPException(400, "version required")
    async with pool().acquire() as conn, conn.transaction():
        await locked(conn, ident, version)
        current = await binding(ident, bid)
        await conn.execute("DELETE FROM finding_traffic_bindings WHERE id=$1 AND finding_id=$2", bid, ident)
        await conn.execute(
            "UPDATE traffic_evidence_snapshots SET unreferenced_at=now() WHERE id=$1 AND NOT EXISTS(SELECT 1 FROM finding_traffic_bindings WHERE snapshot_id=$1)",
            current["snapshot_id"],
        )
        await conn.execute("UPDATE findings SET evidence_version=evidence_version+1 WHERE id=$1", ident)
    return await traffic(ident)


@router.get("/{ident}/traffic/{bid}")
async def detail(ident: int, bid: int, request: Request):
    row = await binding(ident, bid)
    return {
        "binding": binding_dto(row),
        "request": await body(ident, bid, request, "request"),
        "response": await body(ident, bid, request, "response"),
    }


@router.get("/{ident}/traffic/{bid}/body")
async def body(
    ident: int,
    bid: int,
    request: Request,
    side: str = "response",
    offset: int = 0,
    limit: int = 65536,
    download: str = "",
):
    if side not in ("request", "response", "req", "resp") or offset < 0 or limit < 1:
        raise HTTPException(400, "invalid body range or side")
    row = await binding(ident, bid)
    key = "req_hash" if side in ("request", "req") else "resp_hash"
    data = await EvidenceStore(request.app.state.data_dir).get_blob(row[key])
    if data is None:
        raise HTTPException(404, "evidence blob not found")
    if download == "1":
        return Response(
            data,
            media_type="application/octet-stream",
            headers={"Content-Disposition": f'attachment; filename="{side}.bin"'},
        )
    if offset > len(data):
        raise HTTPException(400, "offset exceeds body length")
    length = int(request.query_params.get("length", limit))
    selected = data[offset : offset + min(length, 8192)]
    try:
        text, binary = selected.decode(), False
        binary = "\x00" in text
    except UnicodeError:
        text, binary = "", True
    end = min(len(data), offset + len(selected))
    return {
        "content": "" if binary else text,
        "binary": binary,
        "offset": offset,
        "total": len(data),
        "next_offset": end,
        "truncated": end < len(data),
    }
