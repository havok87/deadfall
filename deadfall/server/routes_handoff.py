"""Handoff receiver registration, log ingestion, and correlation API routes (PARITY-020)."""

from __future__ import annotations

import hashlib
import json
import math
from datetime import datetime, timezone
from typing import Any
from urllib.parse import urlsplit

from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.responses import PlainTextResponse

from deadfall.db.connection import pool
from deadfall.report.handoff import correlate_task_handoff, render_handoff_markdown
from deadfall.server.auth import require_auth

router = APIRouter(prefix="/api/handoff", tags=["handoff"], dependencies=[Depends(require_auth)])

_MAX_LOG_BATCH = 2000


def _clean_text(value: Any, *, limit: int = 0) -> str:
    text = str(value if value is not None else "").replace("\x00", "")
    return text[:limit] if limit > 0 else text


def _strip_nuls(value: Any) -> Any:
    if isinstance(value, str):
        return value.replace("\x00", "")
    if isinstance(value, dict):
        return {_strip_nuls(k): _strip_nuls(v) for k, v in value.items()}
    if isinstance(value, list):
        return [_strip_nuls(v) for v in value]
    return value


def _receiver_dto(row: Any) -> dict[str, Any]:
    return {
        "id": row["id"],
        "task_id": row["task_id"],
        "name": row["name"],
        "kind": row["kind"],
        "endpoint": row["endpoint"],
        "created_at": row["created_at"],
    }


async def _require_task(task_id: int) -> dict[str, Any]:
    row = await pool().fetchrow(
        "SELECT id, exploration_id FROM tasks WHERE id=$1 AND deleted_at IS NULL",
        task_id,
    )
    if not row:
        raise HTTPException(404, "task not found")
    return dict(row)


def _parse_positive_int(value: Any, label: str) -> int:
    if isinstance(value, bool):
        raise HTTPException(400, f"invalid {label}")
    if isinstance(value, int):
        num = value
    elif isinstance(value, str) and value.strip().isdecimal():
        num = int(value.strip())
    else:
        raise HTTPException(400, f"invalid {label}")
    if not 1 <= num <= 9223372036854775807:
        raise HTTPException(400, f"invalid {label}")
    return num


def _parse_received_at(value: Any) -> datetime:
    if value is None or value == "":
        return datetime.now(timezone.utc)
    if isinstance(value, bool):
        raise HTTPException(400, "invalid received_at")
    if isinstance(value, (int, float)):
        if not math.isfinite(float(value)):
            raise HTTPException(400, "invalid received_at")
        try:
            return datetime.fromtimestamp(float(value), tz=timezone.utc)
        except (OverflowError, OSError, ValueError) as exc:
            raise HTTPException(400, "invalid received_at") from exc
    if isinstance(value, str):
        text = value.strip()
        if text.endswith(("Z", "z")):
            text = text[:-1] + "+00:00"
        try:
            dt = datetime.fromisoformat(text)
        except ValueError:
            try:
                num = float(text)
                if not math.isfinite(num):
                    raise ValueError("non-finite")
                return datetime.fromtimestamp(num, tz=timezone.utc)
            except (OverflowError, OSError, ValueError) as exc:
                raise HTTPException(400, "invalid received_at") from exc
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt
    raise HTTPException(400, "invalid received_at")


@router.get("/tasks/{task_id}/receivers")
async def list_receivers(task_id: int) -> dict[str, Any]:
    await _require_task(task_id)
    rows = await pool().fetch(
        "SELECT id, task_id, name, kind, endpoint, created_at "
        "FROM assessment_receivers WHERE task_id=$1 ORDER BY id DESC",
        task_id,
    )
    return {"receivers": [_receiver_dto(r) for r in rows]}


@router.post("/tasks/{task_id}/receivers")
async def create_receiver(task_id: int, body: dict) -> dict[str, Any]:
    await _require_task(task_id)
    name = _clean_text(body.get("name"), limit=200).strip()
    if not name:
        raise HTTPException(400, "receiver name is required")
    kind = _clean_text(body.get("kind") or "http", limit=64).strip().lower() or "http"
    endpoint = _clean_text(body.get("endpoint") or "", limit=1024).strip()
    token = body.get("token")
    token_hash = ""
    if token is not None:
        if not isinstance(token, str):
            raise HTTPException(400, "token must be a string")
        if token.strip():
            token_hash = hashlib.sha256(token.encode("utf-8")).hexdigest()

    row = await pool().fetchrow(
        "INSERT INTO assessment_receivers(task_id, name, kind, endpoint, token_hash) "
        "VALUES($1, $2, $3, $4, $5) "
        "RETURNING id, task_id, name, kind, endpoint, created_at",
        task_id,
        name,
        kind,
        endpoint,
        token_hash,
    )
    return _receiver_dto(row)


def _extract_log_entries(body: dict) -> list[dict[str, Any]]:
    entries: list[dict[str, Any]] = []
    if "logs" in body and body["logs"] is not None:
        raw_logs = body["logs"]
        if not isinstance(raw_logs, list):
            raise HTTPException(400, "logs must be a list of objects")
        for item in raw_logs:
            if not isinstance(item, dict):
                raise HTTPException(400, "each log entry must be an object")
            entries.append(item)

    if "ndjson" in body and body["ndjson"] is not None:
        raw_ndjson = body["ndjson"]
        if not isinstance(raw_ndjson, str):
            raise HTTPException(400, "ndjson must be a string")
        for idx, line in enumerate(raw_ndjson.splitlines(), 1):
            stripped = line.strip()
            if not stripped:
                continue
            try:
                parsed = json.loads(stripped)
            except json.JSONDecodeError as exc:
                raise HTTPException(400, f"invalid ndjson at line {idx}") from exc
            if not isinstance(parsed, dict):
                raise HTTPException(400, f"ndjson line {idx} must be a JSON object")
            entries.append(parsed)

    if not entries:
        raise HTTPException(400, "logs or ndjson entries are required")
    if len(entries) > _MAX_LOG_BATCH:
        raise HTTPException(400, f"at most {_MAX_LOG_BATCH} log entries per request")
    return entries


@router.post("/tasks/{task_id}/logs")
async def ingest_logs(task_id: int, body: dict) -> dict[str, Any]:
    await _require_task(task_id)

    top_receiver_id: int | None = None
    if body.get("receiver_id") is not None:
        top_receiver_id = _parse_positive_int(body["receiver_id"], "receiver_id")
        exists = await pool().fetchval(
            "SELECT id FROM assessment_receivers WHERE id=$1 AND task_id=$2",
            top_receiver_id,
            task_id,
        )
        if not exists:
            raise HTTPException(404, "receiver not found")

    entries = _extract_log_entries(body)
    checked_receivers = {top_receiver_id} if top_receiver_id is not None else set()

    rows_to_insert: list[tuple[Any, ...]] = []
    for entry in entries:
        rec_id = top_receiver_id
        if entry.get("receiver_id") is not None:
            rec_id = _parse_positive_int(entry["receiver_id"], "receiver_id")
            if rec_id not in checked_receivers:
                exists = await pool().fetchval(
                    "SELECT id FROM assessment_receivers WHERE id=$1 AND task_id=$2",
                    rec_id,
                    task_id,
                )
                if not exists:
                    raise HTTPException(404, "receiver not found")
                checked_receivers.add(rec_id)

        received_at = _parse_received_at(
            entry.get("received_at") or entry.get("ts") or entry.get("timestamp")
        )
        method = _clean_text(entry.get("method") or "", limit=32).strip().upper()
        path = _clean_text(entry.get("path") or "", limit=2048).strip()
        host = _clean_text(entry.get("host") or "", limit=512).strip()
        if (not path or not host) and entry.get("url"):
            try:
                parsed_url = urlsplit(str(entry["url"]))
                if not host and parsed_url.hostname:
                    host = _clean_text(parsed_url.hostname, limit=512)
                if not path and parsed_url.path:
                    path = _clean_text(parsed_url.path, limit=2048)
            except ValueError:
                pass
        source_ip = _clean_text(
            entry.get("source_ip") or entry.get("remote_addr") or entry.get("ip") or "",
            limit=128,
        ).strip()

        raw_status = entry.get("status", 200)
        if raw_status is None:
            status = 200
        elif isinstance(raw_status, bool):
            raise HTTPException(400, "invalid log status")
        else:
            try:
                status = int(raw_status)
            except (TypeError, ValueError) as exc:
                raise HTTPException(400, "invalid log status") from exc

        headers_val = entry.get("headers")
        if headers_val is None:
            headers_obj: dict[str, Any] = {}
        elif isinstance(headers_val, dict):
            headers_obj = headers_val
        else:
            raise HTTPException(400, "log headers must be an object")

        headers_json = json.dumps(_strip_nuls(headers_obj), default=lambda v: str(v).replace("\x00", ""))
        body_preview = _clean_text(
            entry.get("body_preview") if "body_preview" in entry else entry.get("body", ""),
            limit=4096,
        )
        marker = _clean_text(entry.get("marker") or "", limit=512).strip()
        raw_json = json.dumps(_strip_nuls(entry), default=lambda v: str(v).replace("\x00", ""))

        rows_to_insert.append(
            (
                rec_id,
                task_id,
                received_at,
                method,
                path,
                source_ip,
                host,
                status,
                headers_json,
                body_preview,
                marker,
                raw_json,
            )
        )

    async with pool().acquire() as conn, conn.transaction():
        await conn.executemany(
            "INSERT INTO assessment_receiver_logs("
            "receiver_id, task_id, received_at, method, path, source_ip, host, status, "
            "headers, body_preview, marker, raw"
            ") VALUES($1, $2, $3, $4, $5, $6, $7, $8, $9::jsonb, $10, $11, $12::jsonb)",
            rows_to_insert,
        )

    return {"inserted": len(rows_to_insert), "task_id": task_id, "receiver_id": top_receiver_id}


@router.get("/tasks/{task_id}/correlate")
async def correlate_task(
    task_id: int,
    request: Request,
    window_seconds: float = 30.0,
    format: str = "json",
):
    if not math.isfinite(window_seconds) or window_seconds < 0 or window_seconds > 86400:
        raise HTTPException(400, "window_seconds must be between 0 and 86400")
    if format not in ("json", "md"):
        raise HTTPException(400, "unsupported format; expected json or md")
    await _require_task(task_id)
    try:
        result = await correlate_task_handoff(
            task_id,
            window_seconds=window_seconds,
            data_dir=getattr(request.app.state, "data_dir", None),
        )
    except ValueError as exc:
        raise HTTPException(404, str(exc)) from exc
    if format == "md":
        return PlainTextResponse(
            render_handoff_markdown(result, task_id=task_id),
            media_type="text/markdown",
        )
    return result
