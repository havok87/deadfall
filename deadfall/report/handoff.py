"""Manual/automated assessment handoff receiver log correlation (PARITY-020)."""

from __future__ import annotations

import json
import math
import re
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

_NUMERIC_RE = re.compile(r"^[+-]?\d+(?:\.\d+)?$")


def _as_text(value: Any) -> str:
    if value is None:
        return ""
    if isinstance(value, bytes):
        return value.decode("utf-8", errors="replace")
    if isinstance(value, dict):
        return json.dumps(value, default=str)
    return str(value)


def _parse_ts(item: dict[str, Any]) -> float | None:
    for key in ("captured_at", "received_at", "ts", "created_at", "timestamp"):
        val = item.get(key)
        if val is None or isinstance(val, bool):
            continue
        if isinstance(val, (int, float)):
            num = float(val)
            return num if math.isfinite(num) else None
        if isinstance(val, datetime):
            dt = val if val.tzinfo is not None else val.replace(tzinfo=timezone.utc)
            return dt.timestamp()
        if isinstance(val, str):
            text = val.strip()
            if not text:
                continue
            if _NUMERIC_RE.fullmatch(text):
                num = float(text)
                return num if math.isfinite(num) else None
            if text.endswith(("Z", "z")):
                text = text[:-1] + "+00:00"
            try:
                dt = datetime.fromisoformat(text)
            except ValueError:
                continue
            if dt.tzinfo is None:
                dt = dt.replace(tzinfo=timezone.utc)
            return dt.timestamp()
    return None


def _norm_host(value: Any) -> str:
    raw = str(value or "").strip()
    if not raw:
        return ""
    try:
        if "://" in raw:
            parsed = urlsplit(raw)
        else:
            parsed = urlsplit("//" + raw)
        return (parsed.hostname or raw).lower()
    except ValueError:
        return raw.lower()


def _norm_path(value: Any) -> str:
    raw = str(value or "").strip()
    if not raw:
        return ""
    if "://" in raw:
        try:
            raw = urlsplit(raw).path
        except ValueError:
            pass
    raw = raw.split("?", 1)[0].split("#", 1)[0]
    if not raw.startswith("/"):
        raw = "/" + raw
    if len(raw) > 1:
        raw = raw.rstrip("/") or "/"
    return raw


def _extract_request_fields(req: dict[str, Any]) -> dict[str, Any]:
    url = _as_text(req.get("url"))
    parsed = None
    if url:
        try:
            parsed = urlsplit(url)
        except ValueError:
            parsed = None
    host = _norm_host(req.get("host") or (parsed.hostname if parsed else ""))
    method = str(req.get("method") or "").strip().upper()
    raw_path = parsed.path if parsed is not None else str(req.get("path") or "").strip()
    if parsed is not None or str(req.get("path") or "").strip():
        path = _norm_path(raw_path or ("/" if parsed is not None else ""))
    else:
        path = ""
    searchable = (url, _as_text(req.get("req_head")), _as_text(req.get("req_body")))
    return {
        "raw": req,
        "ts": _parse_ts(req),
        "host": host,
        "method": method,
        "path": path,
        "searchable": searchable,
    }


def _extract_log_fields(log_entry: dict[str, Any]) -> dict[str, Any]:
    raw_url = str(log_entry.get("url") or "").strip()
    parsed = None
    if raw_url:
        try:
            parsed = urlsplit(raw_url)
        except ValueError:
            parsed = None
    host = _norm_host(log_entry.get("host") or (parsed.hostname if parsed else ""))
    method = str(log_entry.get("method") or "").strip().upper()
    raw_path = str(log_entry.get("path") or "").strip()
    if not raw_path and parsed is not None:
        raw_path = parsed.path or "/"
    path = _norm_path(raw_path) if raw_path else ""
    marker = str(log_entry.get("marker") or "").strip()
    return {
        "raw": log_entry,
        "ts": _parse_ts(log_entry),
        "host": host,
        "method": method,
        "path": path,
        "marker": marker,
    }


def _prepare_activities(activities: list[dict[str, Any]] | None) -> list[dict[str, Any]]:
    prepared: list[dict[str, Any]] = []
    for act in activities or []:
        parts = [
            _as_text(act.get("summary")),
            _as_text(act.get("detail")),
            _as_text(act.get("tool")),
            _as_text(act.get("metadata")),
        ]
        text = " ".join(p for p in parts if p)
        prepared.append(
            {
                "raw": act,
                "ts": _parse_ts(act),
                "text": text,
                "text_lower": text.lower(),
            }
        )
    return prepared


def correlate_events(
    requests: list[dict[str, Any]],
    receiver_logs: list[dict[str, Any]],
    activities: list[dict[str, Any]] | None = None,
    *,
    window_seconds: float = 30.0,
) -> dict[str, Any]:
    """Correlate recorded traffic requests with external receiver logs and native agent activities."""
    win = float(window_seconds)
    if not math.isfinite(win) or win < 0:
        raise ValueError("window_seconds must be a non-negative finite number")

    req_items = [_extract_request_fields(r) for r in requests]
    act_items = _prepare_activities(activities)

    matched: list[dict[str, Any]] = []
    unmatched_logs: list[dict[str, Any]] = []
    matched_req_indices: set[int] = set()

    for raw_log in receiver_logs:
        log_info = _extract_log_fields(raw_log)
        best_rank: tuple[int, int, float, int] | None = None
        best_meta: tuple[int, str, str, float | None] | None = None

        for idx, req_info in enumerate(req_items):
            dt_abs: float | None = None
            if log_info["ts"] is not None and req_info["ts"] is not None:
                dt_abs = abs(log_info["ts"] - req_info["ts"])

            reason = ""
            confidence = ""
            priority = 99

            if log_info["marker"] and any(log_info["marker"] in part for part in req_info["searchable"]):
                priority, reason, confidence = 1, "exact_marker", "high"
            elif (
                log_info["method"]
                and log_info["path"]
                and log_info["method"] == req_info["method"]
                and log_info["path"] == req_info["path"]
                and dt_abs is not None
                and dt_abs <= win
            ):
                priority, reason, confidence = 2, "method_path_time", "medium"
            elif (
                log_info["host"]
                and req_info["host"]
                and log_info["host"] == req_info["host"]
                and dt_abs is not None
                and dt_abs <= win
            ):
                priority, reason, confidence = 3, "host_time", "low"
            else:
                continue

            host_tie = 0 if (log_info["host"] and log_info["host"] == req_info["host"]) else 1
            rank = (priority, host_tie, dt_abs if dt_abs is not None else float("inf"), idx)
            if best_rank is None or rank < best_rank:
                best_rank = rank
                best_meta = (idx, reason, confidence, round(dt_abs, 6) if dt_abs is not None else None)

        if best_meta is None:
            unmatched_logs.append(raw_log)
            continue

        req_idx, reason, confidence, delta_seconds = best_meta
        matched_req_indices.add(req_idx)
        req_info = req_items[req_idx]

        hosts = [h for h in (log_info["host"], req_info["host"]) if h]
        paths = [p for p in (log_info["path"], req_info["path"]) if p and p != "/"]
        marker = log_info["marker"]

        related_activities: list[dict[str, Any]] = []
        for act in act_items:
            in_window = act["ts"] is not None and (
                (log_info["ts"] is not None and abs(act["ts"] - log_info["ts"]) <= win)
                or (req_info["ts"] is not None and abs(act["ts"] - req_info["ts"]) <= win)
            )
            has_marker = bool(marker and marker in act["text"])
            has_host = any(h in act["text_lower"] for h in hosts)
            has_path = any(p in act["text"] for p in paths)
            if in_window or has_marker or has_host or has_path:
                related_activities.append(act["raw"])

        matched.append(
            {
                "receiver_log": raw_log,
                "request": req_info["raw"],
                "match_reason": reason,
                "confidence": confidence,
                "delta_seconds": delta_seconds,
                "activities": related_activities,
            }
        )

    unmatched_requests = [
        req_info["raw"] for idx, req_info in enumerate(req_items) if idx not in matched_req_indices
    ]
    exact_marker_matches = sum(1 for m in matched if m["match_reason"] == "exact_marker")
    return {
        "matched": matched,
        "unmatched_receiver_logs": unmatched_logs,
        "unmatched_requests": unmatched_requests,
        "summary": {
            "total_requests": len(requests),
            "total_receiver_logs": len(receiver_logs),
            "matched_count": len(matched),
            "exact_marker_matches": exact_marker_matches,
            "window_seconds": win,
        },
    }


def render_handoff_markdown(result: dict[str, Any], *, task_id: int | None = None) -> str:
    """Render a handoff correlation report dictionary as Markdown."""
    summary = result.get("summary") or {}
    matched = result.get("matched") or []
    unmatched_logs = result.get("unmatched_receiver_logs") or []
    unmatched_reqs = result.get("unmatched_requests") or []

    header = "# Handoff Correlation" + (f" (Task #{task_id})" if task_id is not None else "")
    parts = [
        header,
        "\n".join(
            [
                "## Summary",
                "",
                f"- Total requests: {summary.get('total_requests', 0)}",
                f"- Total receiver logs: {summary.get('total_receiver_logs', 0)}",
                f"- Matched events: {summary.get('matched_count', len(matched))}",
                f"- Exact marker matches: {summary.get('exact_marker_matches', 0)}",
                f"- Window (seconds): {summary.get('window_seconds', 30.0)}",
            ]
        ),
    ]

    if not matched:
        parts.append("## Matched events\n\nNo correlated events.")
    else:
        lines = ["## Matched events", ""]
        for idx, item in enumerate(matched, 1):
            req = item.get("request") or {}
            log_entry = item.get("receiver_log") or {}
            acts = item.get("activities") or []
            delta = item.get("delta_seconds")
            delta_str = f" · dt={delta:.3f}s" if isinstance(delta, (int, float)) else ""
            confidence = item.get("confidence", "unknown")
            reason = item.get("match_reason", "unknown")
            lines.append(f"### Match #{idx} ({confidence} / {reason}{delta_str})")
            lines.append(
                f"- Request: {req.get('method', '')} {req.get('url', '')} (status {req.get('status', '')})"
            )
            lines.append(
                f"- Receiver log: {log_entry.get('method', '')} {log_entry.get('host', '')}{log_entry.get('path', '')}"
                + (f" · marker={log_entry['marker']}" if log_entry.get("marker") else "")
            )
            if acts:
                lines.append(f"- Native activities ({len(acts)}):")
                for act in acts[:10]:
                    label = act.get("summary") or act.get("tool") or act.get("kind") or "activity"
                    lines.append(f"  - [{act.get('kind', '')}] {label}")
                if len(acts) > 10:
                    lines.append(f"  - ... and {len(acts) - 10} more")
            lines.append("")
        parts.append("\n".join(lines).rstrip())

    if unmatched_logs:
        lines = [f"## Unmatched receiver logs ({len(unmatched_logs)})", ""]
        for entry in unmatched_logs[:100]:
            lines.append(
                f"- {entry.get('method', '')} {entry.get('host', '')}{entry.get('path', '')}"
                + (f" · marker={entry['marker']}" if entry.get("marker") else "")
            )
        if len(unmatched_logs) > 100:
            lines.append(f"- ... and {len(unmatched_logs) - 100} more")
        parts.append("\n".join(lines))

    if unmatched_reqs:
        lines = [f"## Unmatched requests ({len(unmatched_reqs)})", ""]
        for req in unmatched_reqs[:100]:
            lines.append(f"- {req.get('method', '')} {req.get('url', '')} ({req.get('status', '')})")
        if len(unmatched_reqs) > 100:
            lines.append(f"- ... and {len(unmatched_reqs) - 100} more")
        parts.append("\n".join(lines))

    return "\n\n".join(parts) + "\n"


async def correlate_task_handoff(
    task_id: int,
    *,
    window_seconds: float = 30.0,
    data_dir: str | Path | None = None,
) -> dict[str, Any]:
    """Load task traffic, receiver logs, and native activity, then correlate events."""
    from deadfall.db.connection import pool
    from deadfall.db.records import decoded

    task = await pool().fetchrow(
        "SELECT id, exploration_id FROM tasks WHERE id=$1 AND deleted_at IS NULL",
        task_id,
    )
    if not task:
        raise ValueError(f"task {task_id} not found")

    log_rows = await pool().fetch(
        "SELECT * FROM assessment_receiver_logs WHERE task_id=$1 ORDER BY received_at ASC, id ASC",
        task_id,
    )
    receiver_logs = [decoded(r) for r in log_rows]

    act_rows = await pool().fetch(
        "SELECT id, exploration_id, node_id, worker, kind, tool, tool_use_id, is_error, "
        "summary, detail, metadata, created_at "
        "FROM activity WHERE exploration_id=$1 ORDER BY id ASC LIMIT 2000",
        task["exploration_id"],
    )
    activities = [decoded(r) for r in act_rows]

    store = None
    opened_local = False
    try:
        from deadfall.server.routes_traffic import _store as shared_store

        store = shared_store
    except Exception:
        store = None

    if store is None:
        from deadfall.config.config import base_dir
        from deadfall.traffic.store import TrafficStore

        resolved_dir = str(data_dir) if data_dir is not None else str(base_dir() / "data")
        store = TrafficStore(resolved_dir)
        if hasattr(store, "open"):
            await store.open()
        opened_local = True

    try:
        traffic_result = await store.query(task_id=task_id, size=1000)
        requests = list(traffic_result.get("exchanges") or [])
        has_markers = any(str(entry.get("marker") or "").strip() for entry in receiver_logs)
        if has_markers and hasattr(store, "get") and callable(store.get):
            enriched: list[dict[str, Any]] = []
            for req in requests:
                if "req_head" not in req and "req_body" not in req and req.get("id"):
                    try:
                        full = await store.get(req["id"])
                        if isinstance(full, dict):
                            enriched.append(full)
                            continue
                    except Exception:
                        pass
                enriched.append(req)
            requests = enriched
    finally:
        if opened_local and hasattr(store, "close"):
            await store.close()

    return correlate_events(
        requests,
        receiver_logs,
        activities,
        window_seconds=window_seconds,
    )
