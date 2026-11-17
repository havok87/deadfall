from __future__ import annotations

import base64
import time
import uuid
from urllib.parse import urlsplit

import httpx
from fastapi import APIRouter, Depends, HTTPException, Query, Request
from fastapi.responses import FileResponse, Response

from deadfall.server.auth import require_auth
from deadfall.traffic.proxy import TrafficEntry
from deadfall.traffic.store import TrafficStore

router = APIRouter(prefix="/api/traffic", tags=["traffic"], dependencies=[Depends(require_auth)])
_store: TrafficStore | None = None


def set_traffic_store(store):
    global _store
    _store = store


def _get_store():
    if _store is None:
        raise HTTPException(503, "traffic store not initialized")
    return _store


@router.get("")
async def list_traffic(
    request: Request,
    host: str = "",
    method: str = "",
    status: str | None = None,
    path: str = "",
    q: str = "",
    body: str = "",
    resp_min: int | None = None,
    resp_max: int | None = None,
    sort: str = "ts",
    order: str = "desc",
    page: int = Query(0, ge=0),
    size: int = Query(50, ge=1, le=500),
):
    result = await _get_store().query(
        host=host,
        method=method,
        status=status,
        path=path,
        q=q,
        body=body,
        resp_min=resp_min,
        resp_max=resp_max,
        sort=sort,
        order=order,
        page=page + 1,
        size=size,
    )
    return {
        "enabled": bool(request.app.state.proxy_addr),
        "proxy": request.app.state.proxy_addr,
        **result,
        "page": page,
    }


@router.get("/hosts")
async def hosts():
    return {"hosts": await _get_store().hosts()}


@router.delete("")
async def delete_traffic(host: str = ""):
    if not host:
        raise HTTPException(400, "host required")
    deleted, reclaimed = await _get_store().delete_matching(host=host)
    return {"deleted": deleted, "reclaimed": reclaimed}


@router.delete("/hosts")
async def delete_hosts(body: dict):
    if not body.get("hosts"):
        raise HTTPException(400, "hosts required")
    deleted, reclaimed = await _get_store().delete_matching(hosts=body["hosts"])
    return {"deleted": deleted, "reclaimed": reclaimed}


@router.delete("/all")
async def delete_all():
    deleted, reclaimed = await _get_store().delete_matching(all_entries=True)
    return {"deleted": deleted, "reclaimed": reclaimed}


@router.get("/exchange")
async def exchange(id: str):
    record = await _get_store().get(id)
    if not record:
        raise HTTPException(404, "traffic record not found")
    return {
        "req": record["req_head"] + "\n\n" + record["req_body"],
        "resp": record["resp_head"] + "\n\n" + record["resp_body"],
        **record,
    }


@router.get("/blob")
async def blob(hash: str):
    try:
        path = _get_store().blob_path(hash)
    except ValueError as exc:
        raise HTTPException(400, str(exc)) from exc
    if not path.is_file():
        raise HTTPException(404, "blob not found")
    return FileResponse(path, media_type="application/octet-stream", filename=hash)


@router.get("/stream")
async def stream_messages(exchange: str, offset: int = Query(0, ge=0), limit: int = Query(50, ge=1, le=200)):
    if not await _get_store().get(exchange):
        raise HTTPException(404, "traffic exchange not found")
    return await _get_store().stream_messages(exchange, offset=offset, limit=limit)


@router.post("/ingest")
async def ingest(body: dict, request: Request = None):
    if request is not None and len(await request.body()) > 32 * 1024 * 1024:
        raise HTTPException(413, "traffic ingest body is too large")
    task_id = body.get("task_id")
    if task_id is not None:
        try:
            task_id = int(task_id)
        except (ValueError, TypeError):
            raise HTTPException(400, "invalid task_id")
        from deadfall.db.connection import pool

        if not await pool().fetchval("SELECT id FROM tasks WHERE id=$1 AND deleted_at IS NULL", task_id):
            raise HTTPException(404, "task not found")
    exchanges = body.get("exchanges", [])
    if not isinstance(exchanges, list) or len(exchanges) > 50:
        raise HTTPException(400, "at most 50 exchanges per batch")
    ingested = failed = 0
    for item in exchanges:
        try:
            if not isinstance(item, dict):
                raise ValueError("exchange must be an object")
            for name in ("url", "method", "requestBody", "responseBody"):
                if not isinstance(item.get(name, ""), str):
                    raise ValueError(f"{name} must be a string")
            for name in ("requestHeaders", "responseHeaders"):
                headers = item.get(name, {})
                if not isinstance(headers, dict) or any(
                    not isinstance(k, str) or not isinstance(v, str) for k, v in headers.items()
                ):
                    raise ValueError(f"{name} must contain string headers")
            parsed = urlsplit(item["url"])
            if parsed.scheme not in ("http", "https") or not parsed.hostname or not item.get("method"):
                raise ValueError("invalid URL or method")
            req_headers = {k.lower(): v for k, v in item.get("requestHeaders", {}).items()}
            resp_headers = {k.lower(): v for k, v in item.get("responseHeaders", {}).items()}
            method = item["method"].strip().upper()
            if not method:
                raise ValueError("method required")

            def bounded(value):
                raw = value.encode()
                return raw[: 256 * 1024] + b"\n... [truncated by ingest]" if len(raw) > 256 * 1024 else raw

            status = int(item.get("status") or 200)
            entry = TrafficEntry(
                id=uuid.uuid4().hex,
                host=parsed.hostname,
                url=item["url"],
                method=method,
                status=status,
                content_type=resp_headers.get("content-type", ""),
                req_header=f"{method} {parsed.path or '/'}{'?' + parsed.query if parsed.query else ''} HTTP/1.1\n"
                + "\n".join(f"{k}: {v}" for k, v in req_headers.items()),
                resp_header=f"HTTP/1.1 {status}\n" + "\n".join(f"{k}: {v}" for k, v in resp_headers.items()),
                req_body=bounded(item.get("requestBody", "")),
                resp_body=bounded(item.get("responseBody", "")),
                task_id=task_id,
            )
            from deadfall.traffic.lifecycle import record
            await record(_get_store(), entry)
            ingested += 1
        except (ValueError, KeyError, TypeError):
            failed += 1
    return {"ingested": ingested, "failed": failed}


_REPLAY_MAX_BODY = 5 * 1024 * 1024


@router.post("/replay")
async def replay(body: dict):
    from deadfall.agent.egress import execution_proxy, execution_ssl_context

    method = (body.get("method") or "").strip().upper()
    url = (body.get("url") or "").strip()
    if not url or not method:
        raise HTTPException(400, "method and url are required")

    headers = [(n, v) for n, v in (body.get("headers") or [])]
    if body.get("body_base64"):
        req_body = base64.b64decode(body["body_base64"])
    else:
        req_body = (body.get("body") or "").encode()
    truncated = len(req_body) > _REPLAY_MAX_BODY
    req_body = req_body[:_REPLAY_MAX_BODY]

    proxy = await execution_proxy()
    verify = await execution_ssl_context(proxy=proxy)
    start = time.monotonic()
    try:
        async with httpx.AsyncClient(
            proxy=proxy or None, verify=verify, trust_env=False, follow_redirects=False, timeout=60
        ) as client:
            resp = await client.request(method, url, headers=headers, content=req_body)
    except httpx.HTTPError as exc:
        return {
            "status": 0,
            "headers": [],
            "body": "",
            "duration_ms": int((time.monotonic() - start) * 1000),
            "truncated": truncated,
            "error": str(exc),
        }

    duration_ms = int((time.monotonic() - start) * 1000)
    raw = resp.content
    if len(raw) > _REPLAY_MAX_BODY:
        raw = raw[:_REPLAY_MAX_BODY]
        truncated = True
    result = {
        "status": resp.status_code,
        "headers": [[k, v] for k, v in resp.headers.multi_items()],
        "body": raw.decode("utf-8", errors="replace"),
        "duration_ms": duration_ms,
        "truncated": truncated,
    }
    try:
        raw.decode("utf-8")
    except UnicodeDecodeError:
        result["body_base64"] = base64.b64encode(raw).decode()
    return result


@router.get("/{entry_id}")
async def get_traffic(entry_id: str):
    return await exchange(entry_id)


@router.get("/{entry_id}/blob/{role}")
async def get_body(entry_id: str, role: str):
    if role not in ("req", "resp"):
        raise HTTPException(400, "role must be req or resp")
    body = await _get_store().body(entry_id, role)
    if body is None:
        raise HTTPException(404, "body not found")
    return Response(body, media_type="application/octet-stream")
