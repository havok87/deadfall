from __future__ import annotations

import base64
import json
import time
import uuid
from urllib.parse import urlsplit

import httpx
from fastapi import APIRouter, Body, Depends, HTTPException, Query, Request
from fastapi.responses import FileResponse, Response
from starlette.datastructures import UploadFile

from deadfall.server.auth import require_auth
from deadfall.traffic.proxy import TrafficEntry
from deadfall.traffic.store import TrafficStore, decode_http_body

router = APIRouter(prefix="/api/traffic", tags=["traffic"], dependencies=[Depends(require_auth)])
_store: TrafficStore | None = None
_HAR_MAX_BYTES = 32 * 1024 * 1024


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
    rewritten: bool | None = None,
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
        rewritten=rewritten,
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
    store = _get_store()
    record = await store.get(id)
    if not record:
        raise HTTPException(404, "traffic record not found")
    raw_resp = await store.body(id, "resp") or b""
    decoded_resp, enc = decode_http_body(record["resp_head"], raw_resp)
    if enc and enc != "identity" and decoded_resp != raw_resp:
        record["resp_body"] = decoded_resp.decode("utf-8", errors="replace")
    return {
        "req": record["req_head"] + "\n\n" + record["req_body"],
        "resp": record["resp_head"] + "\n\n" + record["resp_body"],
        "resp_content_encoding": enc,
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
async def stream_messages(
    exchange: str,
    offset: int = Query(0, ge=0),
    limit: int = Query(50, ge=1, le=200),
    direction: str = "",
):
    direction = direction.strip()
    if direction and direction not in ("c2s", "s2c", "meta"):
        raise HTTPException(400, "direction must be c2s, s2c, or meta")
    if not await _get_store().get(exchange):
        raise HTTPException(404, "traffic exchange not found")
    return await _get_store().stream_messages(exchange, offset=offset, limit=limit, direction=direction)


async def _validate_optional_task_id(raw_task_id) -> int | None:
    if raw_task_id is None or raw_task_id == "":
        return None
    if isinstance(raw_task_id, bool):
        raise HTTPException(400, "invalid task_id")
    try:
        task_id = int(raw_task_id)
    except (ValueError, TypeError):
        raise HTTPException(400, "invalid task_id")
    from deadfall.db.connection import pool

    if not await pool().fetchval("SELECT id FROM tasks WHERE id=$1 AND deleted_at IS NULL", task_id):
        raise HTTPException(404, "task not found")
    return task_id


@router.post("/import/har")
async def import_har(request: Request, task_id: int | None = None):
    from deadfall.traffic.har import parse_har_entries
    from deadfall.traffic.lifecycle import record

    ctype = (request.headers.get("content-type") or "").lower()
    har_payload: bytes | str | dict
    raw_task_id = task_id

    if "multipart/form-data" in ctype:
        form = await request.form()
        if raw_task_id is None and form.get("task_id") is not None:
            raw_task_id = form.get("task_id")
        upload = form.get("file")
        if upload is None:
            for val in form.values():
                if isinstance(val, UploadFile):
                    upload = val
                    break
        if upload is None or not hasattr(upload, "read"):
            raise HTTPException(400, "HAR file upload is required")
        raw_bytes = await upload.read(_HAR_MAX_BYTES + 1)
        if len(raw_bytes) > _HAR_MAX_BYTES:
            raise HTTPException(413, "HAR import body is too large")
        har_payload = raw_bytes
    else:
        raw_bytes = await request.body()
        if len(raw_bytes) > _HAR_MAX_BYTES:
            raise HTTPException(413, "HAR import body is too large")
        try:
            parsed = json.loads(raw_bytes)
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise HTTPException(400, "invalid HAR JSON") from exc
        if isinstance(parsed, dict) and "har" in parsed and "log" not in parsed:
            har_payload = parsed["har"]
            if raw_task_id is None and parsed.get("task_id") is not None:
                raw_task_id = parsed["task_id"]
        else:
            har_payload = parsed

    validated_task_id = await _validate_optional_task_id(raw_task_id)
    try:
        entries = parse_har_entries(har_payload, max_bytes=_HAR_MAX_BYTES, task_id=validated_task_id)
    except ValueError as exc:
        raise HTTPException(400, str(exc)) from exc

    store = _get_store()
    ids: list[str] = []
    for entry in entries:
        while await store.get(entry.id) is not None:
            entry.id = uuid.uuid4().hex
        await record(store, entry)
        ids.append(entry.id)
    return {"imported": len(ids), "ids": ids}


@router.get("/export/har")
async def export_har(
    host: str = "",
    method: str = "",
    q: str = "",
    status: str | None = None,
    rewritten: bool | None = None,
    task_id: int | None = None,
    ids: str = "",
    limit: int = Query(500, ge=1, le=2000),
):
    from deadfall.traffic.har import build_har

    store = _get_store()
    records: list[dict] = []
    if ids.strip():
        id_list = [part.strip() for part in ids.split(",") if part.strip()][:limit]
        for ident in id_list:
            rec = await store.get(ident)
            if rec:
                rec["req_body"] = await store.body(ident, "req") or b""
                rec["resp_body"] = await store.body(ident, "resp") or b""
                records.append(rec)
    else:
        res = await store.query(
            host=host,
            method=method,
            q=q,
            status=status,
            rewritten=rewritten,
            task_id=task_id,
            page=1,
            size=limit,
        )
        for item in res["exchanges"]:
            ident = item["id"]
            rec = await store.get(ident)
            if rec:
                rec["req_body"] = await store.body(ident, "req") or b""
                rec["resp_body"] = await store.body(ident, "resp") or b""
                records.append(rec)

    har_doc = build_har(records)
    return Response(
        content=json.dumps(har_doc),
        media_type="application/json",
        headers={"Content-Disposition": 'attachment; filename="traffic.har"'},
    )


@router.get("/rewrite-rules")
async def list_rewrite_rules():
    from deadfall.db.connection import pool
    from deadfall.db.records import decoded

    rows = await pool().fetch("SELECT * FROM traffic_rewrite_rules ORDER BY priority ASC, id ASC")
    return {"rules": [decoded(r) for r in rows]}


@router.post("/rewrite-rules", status_code=201)
async def create_rewrite_rule(body: dict):
    from deadfall.db.records import insert
    from deadfall.traffic.rewrites import invalidate_rewrite_cache, validate_rewrite_rule

    try:
        data = validate_rewrite_rule(body)
    except ValueError as exc:
        raise HTTPException(400, str(exc)) from exc
    row = await insert("traffic_rewrite_rules", data)
    invalidate_rewrite_cache()
    return row


@router.put("/rewrite-rules/{rule_id}")
@router.patch("/rewrite-rules/{rule_id}")
async def update_rewrite_rule(rule_id: int, body: dict):
    from deadfall.db.records import get, update
    from deadfall.traffic.rewrites import invalidate_rewrite_cache, validate_rewrite_rule

    existing = await get("traffic_rewrite_rules", rule_id)
    if not existing:
        raise HTTPException(404, "rewrite rule not found")
    allowed_fields = {
        "name",
        "enabled",
        "priority",
        "phase",
        "match_host",
        "match_path",
        "match_method",
        "action",
        "target",
        "value",
        "replace_with",
        "note",
    }
    merged = {**existing, **{k: v for k, v in body.items() if k in allowed_fields}}
    try:
        validated = validate_rewrite_rule(merged)
    except ValueError as exc:
        raise HTTPException(400, str(exc)) from exc
    row = await update("traffic_rewrite_rules", rule_id, validated)
    invalidate_rewrite_cache()
    return row


@router.delete("/rewrite-rules/{rule_id}")
async def delete_rewrite_rule(rule_id: int):
    from deadfall.db.records import delete
    from deadfall.traffic.rewrites import invalidate_rewrite_cache

    if not await delete("traffic_rewrite_rules", rule_id):
        raise HTTPException(404, "rewrite rule not found")
    invalidate_rewrite_cache()
    return {"deleted": rule_id}


@router.post("/rewrite-rules/{rule_id}/toggle")
async def toggle_rewrite_rule(rule_id: int, body: dict | None = Body(default=None)):
    from deadfall.db.records import get, update
    from deadfall.traffic.rewrites import invalidate_rewrite_cache

    row = await get("traffic_rewrite_rules", rule_id)
    if not row:
        raise HTTPException(404, "rewrite rule not found")
    enabled = bool(body["enabled"]) if isinstance(body, dict) and "enabled" in body else (not row["enabled"])
    await update("traffic_rewrite_rules", rule_id, {"enabled": enabled})
    invalidate_rewrite_cache()
    return {"ok": True, "id": rule_id, "enabled": enabled}


def _validate_hook_meta(body: dict, *, existing: dict | None = None) -> dict:
    src = {**(existing or {}), **body}
    name = str(src.get("name") or "").strip()
    if not name or len(name) > 200:
        raise HTTPException(400, "name is required and must be at most 200 characters")
    phase = str(src.get("phase") or "request").strip().lower()
    if phase not in ("request", "response", "both"):
        raise HTTPException(400, "phase must be request, response, or both")
    enabled_raw = src.get("enabled", False)
    if not isinstance(enabled_raw, bool):
        raise HTTPException(400, "enabled must be boolean")
    prio_raw = src.get("priority", 100)
    if isinstance(prio_raw, bool):
        raise HTTPException(400, "priority must be an integer")
    try:
        priority = int(prio_raw)
    except (TypeError, ValueError) as exc:
        raise HTTPException(400, "priority must be an integer") from exc
    return {
        "name": name,
        "description": str(src.get("description") or "").strip(),
        "enabled": enabled_raw,
        "phase": phase,
        "match_host": str(src.get("match_host") or "").strip(),
        "match_path": str(src.get("match_path") or "").strip(),
        "priority": priority,
    }


@router.get("/hooks")
async def list_hooks():
    from deadfall.db.connection import pool
    from deadfall.db.records import decoded

    rows = await pool().fetch(
        "SELECT h.*, COALESCE(v.code, '') AS code "
        "FROM traffic_hooks h "
        "LEFT JOIN traffic_hook_versions v ON v.hook_id = h.id AND v.version = h.active_version "
        "ORDER BY h.priority ASC, h.id ASC"
    )
    return {"hooks": [decoded(r) for r in rows]}


@router.post("/hooks", status_code=201)
async def create_hook(body: dict, actor: dict = Depends(require_auth)):
    from asyncpg import UniqueViolationError
    from deadfall.db.connection import pool
    from deadfall.db.records import insert
    from deadfall.traffic.hookvm import invalidate_hook_cache, validate_hook_code

    meta = _validate_hook_meta(body)
    code = body.get("code")
    if not isinstance(code, str) or not code.strip():
        raise HTTPException(400, "hook code is required")
    try:
        validate_hook_code(code)
    except ValueError as exc:
        raise HTTPException(400, str(exc)) from exc

    try:
        async with pool().acquire() as conn, conn.transaction():
            hook_row = await insert(
                "traffic_hooks",
                {**meta, "active_version": 1},
                connection=conn,
            )
            ver_row = await insert(
                "traffic_hook_versions",
                {
                    "hook_id": hook_row["id"],
                    "version": 1,
                    "code": code,
                    "note": str(body.get("note") or "").strip(),
                    "created_by": str((actor or {}).get("sub") or ""),
                },
                connection=conn,
            )
    except UniqueViolationError as exc:
        raise HTTPException(409, "hook name already exists") from exc

    invalidate_hook_cache()
    return {**hook_row, "code": ver_row["code"]}


@router.post("/hooks/dry-run")
async def dry_run_traffic_hook(body: dict):
    from deadfall.traffic.hookvm import dry_run_hook

    code = body.get("code")
    if not isinstance(code, str):
        raise HTTPException(400, "code must be a string")
    phase = str(body.get("phase") or "request").strip().lower()
    if phase not in ("request", "response"):
        raise HTTPException(400, "phase must be request or response")
    sample = body.get("sample")
    if sample is not None and not isinstance(sample, dict):
        raise HTTPException(400, "sample must be an object")
    return dry_run_hook(code, phase=phase, sample=sample)


@router.get("/hooks/{hook_id}")
async def get_hook(hook_id: int):
    from deadfall.db.connection import pool
    from deadfall.db.records import decoded

    row = await pool().fetchrow(
        "SELECT h.*, COALESCE(v.code, '') AS code "
        "FROM traffic_hooks h "
        "LEFT JOIN traffic_hook_versions v ON v.hook_id = h.id AND v.version = h.active_version "
        "WHERE h.id = $1",
        hook_id,
    )
    if not row:
        raise HTTPException(404, "hook not found")
    versions = await pool().fetch(
        "SELECT * FROM traffic_hook_versions WHERE hook_id = $1 ORDER BY version DESC",
        hook_id,
    )
    return {**decoded(row), "versions": [decoded(v) for v in versions]}


@router.put("/hooks/{hook_id}")
@router.patch("/hooks/{hook_id}")
async def update_hook(hook_id: int, body: dict, actor: dict = Depends(require_auth)):
    from asyncpg import UniqueViolationError
    from deadfall.db.connection import pool
    from deadfall.db.records import decoded, insert, update
    from deadfall.traffic.hookvm import invalidate_hook_cache, validate_hook_code

    code = body.get("code")
    if "code" in body:
        if not isinstance(code, str) or not code.strip():
            raise HTTPException(400, "hook code must be a non-empty string")
        try:
            validate_hook_code(code)
        except ValueError as exc:
            raise HTTPException(400, str(exc)) from exc

    try:
        async with pool().acquire() as conn, conn.transaction():
            current_raw = await conn.fetchrow("SELECT * FROM traffic_hooks WHERE id = $1 FOR UPDATE", hook_id)
            if not current_raw:
                raise HTTPException(404, "hook not found")
            current = decoded(current_raw)
            meta = _validate_hook_meta(body, existing=current)
            changes = dict(meta)
            if "code" in body:
                max_ver = await conn.fetchval(
                    "SELECT COALESCE(MAX(version), 0) FROM traffic_hook_versions WHERE hook_id = $1",
                    hook_id,
                )
                next_ver = int(max_ver) + 1
                await insert(
                    "traffic_hook_versions",
                    {
                        "hook_id": hook_id,
                        "version": next_ver,
                        "code": code,
                        "note": str(body.get("note") or "").strip(),
                        "created_by": str((actor or {}).get("sub") or ""),
                    },
                    connection=conn,
                )
                changes["active_version"] = next_ver
            updated = await update("traffic_hooks", hook_id, changes, connection=conn)
            active_code = await conn.fetchval(
                "SELECT code FROM traffic_hook_versions WHERE hook_id = $1 AND version = $2",
                hook_id,
                updated["active_version"],
            )
    except UniqueViolationError as exc:
        raise HTTPException(409, "hook name already exists") from exc

    invalidate_hook_cache()
    return {**updated, "code": active_code or ""}


@router.delete("/hooks/{hook_id}")
async def delete_hook(hook_id: int):
    from deadfall.db.records import delete
    from deadfall.traffic.hookvm import invalidate_hook_cache

    if not await delete("traffic_hooks", hook_id):
        raise HTTPException(404, "hook not found")
    invalidate_hook_cache()
    return {"deleted": hook_id}


@router.post("/hooks/{hook_id}/toggle")
async def toggle_hook(hook_id: int, body: dict | None = Body(default=None)):
    from deadfall.db.records import get, update
    from deadfall.traffic.hookvm import invalidate_hook_cache

    row = await get("traffic_hooks", hook_id)
    if not row:
        raise HTTPException(404, "hook not found")
    enabled = bool(body["enabled"]) if isinstance(body, dict) and "enabled" in body else (not row["enabled"])
    await update("traffic_hooks", hook_id, {"enabled": enabled})
    invalidate_hook_cache()
    return {"ok": True, "id": hook_id, "enabled": enabled}


@router.get("/hooks/{hook_id}/versions")
async def list_hook_versions(hook_id: int):
    from deadfall.db.connection import pool
    from deadfall.db.records import decoded, get

    if not await get("traffic_hooks", hook_id):
        raise HTTPException(404, "hook not found")
    rows = await pool().fetch(
        "SELECT * FROM traffic_hook_versions WHERE hook_id = $1 ORDER BY version DESC",
        hook_id,
    )
    return {"versions": [decoded(r) for r in rows]}


@router.post("/hooks/{hook_id}/rollback")
async def rollback_hook(hook_id: int, body: dict):
    from deadfall.db.connection import pool
    from deadfall.db.records import decoded, update
    from deadfall.traffic.hookvm import invalidate_hook_cache

    version = body.get("version")
    if isinstance(version, bool) or not isinstance(version, int) or version < 1:
        raise HTTPException(400, "version must be a positive integer")

    async with pool().acquire() as conn, conn.transaction():
        hook_raw = await conn.fetchrow("SELECT * FROM traffic_hooks WHERE id = $1 FOR UPDATE", hook_id)
        if not hook_raw:
            raise HTTPException(404, "hook not found")
        ver_raw = await conn.fetchrow(
            "SELECT * FROM traffic_hook_versions WHERE hook_id = $1 AND version = $2",
            hook_id,
            version,
        )
        if not ver_raw:
            raise HTTPException(404, "hook version not found")
        updated = await update("traffic_hooks", hook_id, {"active_version": version}, connection=conn)
        ver = decoded(ver_raw)

    invalidate_hook_cache()
    return {**updated, "code": ver["code"]}


@router.get("/raw/tcp")
async def list_raw_tcp(
    task_id: int | None = None,
    host: str = "",
    protocol: str = "",
    limit: int = Query(100, ge=1, le=500),
    offset: int = Query(0, ge=0),
):
    return await _get_store().list_raw_tcp(
        task_id=task_id,
        host=host,
        protocol=protocol,
        limit=limit,
        offset=offset,
    )


@router.get("/raw/udp")
async def list_raw_udp(
    task_id: int | None = None,
    host: str = "",
    direction: str = "",
    limit: int = Query(100, ge=1, le=500),
    offset: int = Query(0, ge=0),
):
    return await _get_store().list_raw_udp(
        task_id=task_id,
        host=host,
        direction=direction,
        limit=limit,
        offset=offset,
    )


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
async def replay(body: dict, apply_rules: bool = False):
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

    should_apply = bool(body.get("apply_rules", apply_rules))
    applied_rules: list[dict] = []
    if should_apply:
        from deadfall.traffic.hookvm import apply_hooks, load_enabled_hooks
        from deadfall.traffic.rewrites import apply_request_rules, load_enabled_rewrite_rules

        rules = await load_enabled_rewrite_rules()
        method, url, headers, req_body, applied_rules = apply_request_rules(
            rules, method=method, url=url, headers=headers, body=req_body
        )
        hooks = await load_enabled_hooks()
        if hooks:
            method, url, _, headers, req_body, hook_applied = apply_hooks(
                hooks,
                phase="request",
                method=method,
                url=url,
                headers=headers,
                body=req_body,
            )
            applied_rules.extend(hook_applied)
        if len(req_body) > _REPLAY_MAX_BODY:
            req_body = req_body[:_REPLAY_MAX_BODY]
            truncated = True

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
            "applied_rules": applied_rules,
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
        "applied_rules": applied_rules,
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
