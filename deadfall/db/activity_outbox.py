"""Durable activity outbox & local JSONL spool for resilient activity writes (PARITY-035)."""

from __future__ import annotations

import asyncio
import json
import logging
import os
import threading
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

log = logging.getLogger("deadfall.db.activity_outbox")

_spool_lock = threading.Lock()
_replay_lock = asyncio.Lock()
_spool_path: Path | None = None


def configure_spool(data_dir: str | Path) -> Path:
    global _spool_path
    root = Path(data_dir)
    root.mkdir(parents=True, exist_ok=True)
    _spool_path = root / "activity_outbox.jsonl"
    return _spool_path


def get_spool_path() -> Path | None:
    return _spool_path


def spool_record(payload: dict[str, Any], error: str = "") -> bool:
    """Append a failed activity write to the local JSONL spool file."""
    path = _spool_path
    if path is None:
        return False
    entry = {
        "ts": datetime.now(timezone.utc).isoformat(),
        "payload": payload,
        "error": str(error)[:500],
    }
    line = json.dumps(entry, default=str, ensure_ascii=False) + "\n"
    with _spool_lock:
        path.parent.mkdir(parents=True, exist_ok=True)
        with open(path, "a", encoding="utf-8") as fh:
            fh.write(line)
            fh.flush()
            os.fsync(fh.fileno())
    return True


def read_spool() -> list[dict[str, Any]]:
    path = _spool_path
    if path is None or not path.is_file():
        return []
    entries: list[dict[str, Any]] = []
    with _spool_lock:
        for raw in path.read_text(encoding="utf-8", errors="replace").splitlines():
            raw = raw.strip()
            if not raw:
                continue
            try:
                parsed = json.loads(raw)
                if isinstance(parsed, dict) and isinstance(parsed.get("payload"), dict):
                    entries.append(parsed)
            except json.JSONDecodeError:
                continue
    return entries


def _write_spool_entries(entries: list[dict[str, Any]]) -> None:
    path = _spool_path
    if path is None:
        return
    with _spool_lock:
        if not entries:
            if path.exists():
                path.unlink()
            return
        tmp = path.with_suffix(".jsonl.tmp")
        with open(tmp, "w", encoding="utf-8") as fh:
            for item in entries:
                fh.write(json.dumps(item, default=str, ensure_ascii=False) + "\n")
            fh.flush()
            os.fsync(fh.fileno())
        tmp.replace(path)


def clear_spool() -> None:
    _write_spool_entries([])


async def enqueue_db_outbox(payload: dict[str, Any], error: str = "") -> bool:
    """Persist a failed activity write in PostgreSQL activity_outbox, falling back to disk spool."""
    try:
        from deadfall.db.connection import pool

        await pool().execute(
            "INSERT INTO activity_outbox(payload, attempts, last_error, next_attempt_at) "
            "VALUES($1::jsonb, 1, $2, now() + interval '5 seconds')",
            json.dumps(payload, default=str),
            str(error)[:500],
        )
        return True
    except Exception as exc:
        log.warning("activity_outbox DB insert failed (%s); falling back to disk spool", exc)
        return spool_record(payload, error=f"{error}; db_outbox={exc}")


async def replay_outbox(limit: int = 500) -> dict[str, int]:
    """Replay spooled disk records and pending PostgreSQL activity_outbox rows."""
    async with _replay_lock:
        return await _replay_outbox_locked(limit=limit)


async def _replay_outbox_locked(limit: int = 500) -> dict[str, int]:
    from deadfall.db.connection import pool
    from deadfall.db.records import insert

    replayed = 0
    failed = 0
    spool_drained = 0

    # 1. Drain local disk spool first
    spooled: list[dict[str, Any]] = []
    path = _spool_path
    drain_path: Path | None = None
    if path is not None:
        drain_path = path.with_suffix(".jsonl.draining")
        with _spool_lock:
            if not drain_path.is_file() and path.is_file():
                path.replace(drain_path)
        if drain_path.is_file():
            for raw in drain_path.read_text(encoding="utf-8", errors="replace").splitlines():
                raw = raw.strip()
                if not raw:
                    continue
                try:
                    parsed = json.loads(raw)
                    if isinstance(parsed, dict) and isinstance(parsed.get("payload"), dict):
                        spooled.append(parsed)
                except json.JSONDecodeError:
                    continue
    remaining_spool: list[dict[str, Any]] = []
    for item in spooled:
        payload = item.get("payload") or {}
        try:
            await insert("activity", payload)
            replayed += 1
            spool_drained += 1
        except Exception as exc:
            try:
                await pool().execute(
                    "INSERT INTO activity_outbox(payload, attempts, last_error, next_attempt_at) "
                    "VALUES($1::jsonb, 1, $2, now() + interval '15 seconds')",
                    json.dumps(payload, default=str),
                    str(exc)[:500],
                )
                spool_drained += 1
            except Exception:
                remaining_spool.append(item)
                failed += 1
    if remaining_spool and path is not None:
        with _spool_lock:
            path.parent.mkdir(parents=True, exist_ok=True)
            with open(path, "a", encoding="utf-8") as fh:
                for item in remaining_spool:
                    fh.write(json.dumps(item, default=str, ensure_ascii=False) + "\n")
                fh.flush()
                os.fsync(fh.fileno())
    if drain_path is not None:
        drain_path.unlink(missing_ok=True)

    # 2. Replay pending PostgreSQL activity_outbox rows
    rows = await pool().fetch(
        "SELECT id, payload, attempts FROM activity_outbox "
        "WHERE delivered_at IS NULL AND next_attempt_at <= now() "
        "ORDER BY id ASC LIMIT $1",
        max(1, min(int(limit), 2000)),
    )
    for row in rows:
        raw_payload = row["payload"]
        payload = json.loads(raw_payload) if isinstance(raw_payload, str) else dict(raw_payload)
        try:
            await insert("activity", payload)
            await pool().execute(
                "UPDATE activity_outbox SET delivered_at = now(), last_error = '' WHERE id = $1",
                row["id"],
            )
            replayed += 1
        except Exception as exc:
            attempts = int(row["attempts"] or 0) + 1
            backoff_s = min(3600, 15 * (2 ** min(attempts, 8)))
            next_at = datetime.now(timezone.utc) + timedelta(seconds=backoff_s)
            await pool().execute(
                "UPDATE activity_outbox SET attempts = $2, last_error = $3, next_attempt_at = $4 WHERE id = $1",
                row["id"],
                attempts,
                str(exc)[:500],
                next_at,
            )
            failed += 1

    return {"replayed": replayed, "failed": failed, "spool_drained": spool_drained}
