"""HAR 1.2 import and export helpers."""

from __future__ import annotations

import base64
import http
import json
import math
import re
import time
import uuid
from datetime import datetime, timezone
from typing import Any
from urllib.parse import parse_qsl, urlencode, urlsplit

MAX_HAR_BYTES = 32 * 1024 * 1024
MAX_HAR_ENTRIES = 2000

_ISO_FRAC_RE = re.compile(
    r"^(\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2})(?:\.(\d+))?(Z|[+-]\d{2}:?\d{2})?$",
    re.IGNORECASE,
)


def _clean_header_token(value: Any) -> str:
    return str(value if value is not None else "").replace("\r", "").replace("\n", "")


def _parse_iso_timestamp(value: Any) -> float:
    if isinstance(value, (int, float)) and not isinstance(value, bool) and math.isfinite(value):
        return float(value)
    if not isinstance(value, str):
        return time.time()
    text = value.strip()
    if not text:
        return time.time()
    m = _ISO_FRAC_RE.match(text)
    if m:
        base, frac, tz = m.groups()
        base = base.replace(" ", "T")
        if frac:
            frac = (frac + "000000")[:6]
            base = f"{base}.{frac}"
        if not tz or tz.upper() == "Z":
            tz = "+00:00"
        elif len(tz) == 5 and tz[0] in "+-":
            tz = f"{tz[:3]}:{tz[3:]}"
        text = base + tz
    else:
        if text.endswith(("Z", "z")):
            text = text[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(text)
    except ValueError:
        return time.time()
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.timestamp()


def _format_iso_timestamp(value: Any) -> str:
    if isinstance(value, datetime):
        dt = value if value.tzinfo is not None else value.replace(tzinfo=timezone.utc)
        return dt.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")
    if isinstance(value, (int, float)) and not isinstance(value, bool) and math.isfinite(value):
        return datetime.fromtimestamp(float(value), timezone.utc).isoformat().replace("+00:00", "Z")
    if isinstance(value, str) and value.strip():
        ts = _parse_iso_timestamp(value)
        return datetime.fromtimestamp(ts, timezone.utc).isoformat().replace("+00:00", "Z")
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def _decode_b64(text: str) -> bytes:
    compact = "".join(text.split())
    try:
        return base64.b64decode(compact, validate=True)
    except Exception as exc:
        raise ValueError("invalid base64 body in HAR entry") from exc


def _parse_raw_headers(head_text: str) -> tuple[str, list[dict[str, str]]]:
    lines = [line for line in (head_text or "").splitlines() if line.strip()]
    if not lines:
        return "HTTP/1.1", []
    http_version = "HTTP/1.1"
    start_idx = 0
    first = lines[0].strip()
    if ":" not in first or first.upper().startswith("HTTP/"):
        parts = first.split()
        if first.upper().startswith("HTTP/"):
            http_version = parts[0]
            start_idx = 1
        elif len(parts) >= 3 and parts[-1].upper().startswith("HTTP/"):
            http_version = parts[-1]
            start_idx = 1
        elif ":" not in first:
            start_idx = 1
    headers: list[dict[str, str]] = []
    for line in lines[start_idx:]:
        if ":" not in line:
            continue
        name, val = line.split(":", 1)
        headers.append({"name": name.strip(), "value": val.lstrip()})
    return http_version, headers


def _to_bytes(val: Any) -> bytes:
    if val is None:
        return b""
    if isinstance(val, (bytes, bytearray, memoryview)):
        return bytes(val)
    return str(val).encode("utf-8", errors="replace")


def _is_utf8_text(raw: bytes) -> tuple[bool, str]:
    if b"\x00" in raw:
        return False, ""
    try:
        return True, raw.decode("utf-8")
    except UnicodeDecodeError:
        return False, ""


def parse_har(
    raw: bytes | str | dict[str, Any],
    *,
    max_bytes: int = MAX_HAR_BYTES,
    max_entries: int = MAX_HAR_ENTRIES,
    task_id: int | None = None,
    entry_cls: Any = None,
) -> list[Any]:
    """Parse a HAR 1.2 payload into normalized exchange dicts or entry objects."""
    if isinstance(raw, (bytes, bytearray)):
        raw_bytes = bytes(raw)
        if len(raw_bytes) > max_bytes:
            raise ValueError(f"HAR payload exceeds {max_bytes} byte limit")
        try:
            text = raw_bytes.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise ValueError("HAR payload must be valid UTF-8") from exc
        try:
            data = json.loads(text)
        except json.JSONDecodeError as exc:
            raise ValueError("invalid HAR JSON") from exc
    elif isinstance(raw, str):
        if len(raw.encode("utf-8")) > max_bytes:
            raise ValueError(f"HAR payload exceeds {max_bytes} byte limit")
        try:
            data = json.loads(raw)
        except json.JSONDecodeError as exc:
            raise ValueError("invalid HAR JSON") from exc
    elif isinstance(raw, dict):
        encoded = json.dumps(raw).encode("utf-8")
        if len(encoded) > max_bytes:
            raise ValueError(f"HAR payload exceeds {max_bytes} byte limit")
        data = raw
    else:
        raise ValueError("HAR payload must be JSON bytes, string, or object")

    if not isinstance(data, dict):
        raise ValueError("HAR root must be a JSON object")
    log_obj = data.get("log")
    if not isinstance(log_obj, dict):
        raise ValueError("HAR payload missing log object")
    entries = log_obj.get("entries")
    if not isinstance(entries, list):
        raise ValueError("HAR log.entries must be a list")
    if len(entries) > max_entries:
        raise ValueError(f"HAR exceeds maximum of {max_entries} entries")

    parsed_items: list[Any] = []
    for idx, item in enumerate(entries):
        if not isinstance(item, dict):
            raise ValueError(f"HAR entry {idx} must be an object")
        req = item.get("request")
        resp = item.get("response")
        if not isinstance(req, dict) or not isinstance(resp, dict):
            raise ValueError(f"HAR entry {idx} must contain request and response objects")

        url = str(req.get("url") or "").strip()
        parsed_url = urlsplit(url)
        if parsed_url.scheme.lower() not in ("http", "https") or not parsed_url.hostname:
            raise ValueError(f"HAR entry {idx} has invalid HTTP(S) URL")
        host = parsed_url.hostname.lower()

        method = str(req.get("method") or "").strip().upper()
        if not method:
            raise ValueError(f"HAR entry {idx} missing request method")

        raw_status = resp.get("status", 0)
        if isinstance(raw_status, bool):
            raise ValueError(f"HAR entry {idx} has invalid status")
        try:
            status = int(raw_status or 0)
        except (TypeError, ValueError) as exc:
            raise ValueError(f"HAR entry {idx} has invalid status") from exc
        if status < 0:
            raise ValueError(f"HAR entry {idx} has invalid status")

        req_http_ver = _clean_header_token(req.get("httpVersion") or "HTTP/1.1").strip() or "HTTP/1.1"
        req_target = (parsed_url.path or "/") + (f"?{parsed_url.query}" if parsed_url.query else "")
        req_hdr_lines = [f"{method} {req_target} {req_http_ver}"]
        req_headers = req.get("headers") or []
        if not isinstance(req_headers, list):
            raise ValueError(f"HAR entry {idx} request.headers must be a list")
        for h in req_headers:
            if not isinstance(h, dict):
                continue
            name = _clean_header_token(h.get("name", "")).strip()
            if not name:
                continue
            val = _clean_header_token(h.get("value", ""))
            req_hdr_lines.append(f"{name}: {val}")
        req_header = "\n".join(req_hdr_lines)

        req_body = b""
        post_data = req.get("postData")
        if isinstance(post_data, dict):
            if post_data.get("text") is not None:
                p_text = str(post_data["text"])
                if str(post_data.get("encoding") or "").strip().lower() == "base64":
                    req_body = _decode_b64(p_text)
                else:
                    req_body = p_text.encode("utf-8", errors="replace")
            elif isinstance(post_data.get("params"), list) and post_data["params"]:
                pairs = [
                    (str(p.get("name", "")), str(p.get("value", "")))
                    for p in post_data["params"]
                    if isinstance(p, dict)
                ]
                req_body = urlencode(pairs).encode("utf-8")

        resp_http_ver = _clean_header_token(resp.get("httpVersion") or "HTTP/1.1").strip() or "HTTP/1.1"
        status_text = _clean_header_token(resp.get("statusText") or "").strip()
        resp_start = f"{resp_http_ver} {status}" + (f" {status_text}" if status_text else "")
        resp_hdr_lines = [resp_start]
        content_type = ""
        resp_headers = resp.get("headers") or []
        if not isinstance(resp_headers, list):
            raise ValueError(f"HAR entry {idx} response.headers must be a list")
        for h in resp_headers:
            if not isinstance(h, dict):
                continue
            name = _clean_header_token(h.get("name", "")).strip()
            if not name:
                continue
            val = _clean_header_token(h.get("value", ""))
            resp_hdr_lines.append(f"{name}: {val}")
            if not content_type and name.lower() == "content-type":
                content_type = val
        resp_header = "\n".join(resp_hdr_lines)

        resp_body = b""
        content = resp.get("content")
        if isinstance(content, dict):
            if not content_type and content.get("mimeType"):
                content_type = _clean_header_token(content.get("mimeType", "")).strip()
            if content.get("text") is not None:
                c_text = str(content["text"])
                c_enc = str(content.get("encoding") or "").strip().lower()
                if c_enc == "base64":
                    resp_body = _decode_b64(c_text)
                else:
                    resp_body = c_text.encode("utf-8", errors="replace")

        captured_at = _parse_iso_timestamp(item.get("startedDateTime"))
        record_dict = {
            "id": uuid.uuid4().hex,
            "host": host,
            "url": url,
            "method": method,
            "status": status,
            "content_type": content_type,
            "req_header": req_header,
            "resp_header": resp_header,
            "req_body": req_body,
            "resp_body": resp_body,
            "captured_at": captured_at,
            "task_id": task_id,
        }
        if entry_cls is not None:
            record_dict["captured_at"] = datetime.fromtimestamp(captured_at, timezone.utc)
            parsed_items.append(entry_cls(**record_dict))
        else:
            parsed_items.append(record_dict)

    return parsed_items


def parse_har_entries(
    raw: bytes | str | dict[str, Any],
    *,
    max_bytes: int = MAX_HAR_BYTES,
    max_entries: int = MAX_HAR_ENTRIES,
    task_id: int | None = None,
) -> list[Any]:
    """Parse HAR 1.2 data directly into TrafficEntry instances."""
    from deadfall.traffic.proxy import TrafficEntry

    return parse_har(
        raw,
        max_bytes=max_bytes,
        max_entries=max_entries,
        task_id=task_id,
        entry_cls=TrafficEntry,
    )


def build_har(records: list[dict[str, Any]]) -> dict[str, Any]:
    """Build a HAR 1.2 document from stored traffic records."""
    entries: list[dict[str, Any]] = []
    for rec in records:
        url = str(rec.get("url") or "")
        method = str(rec.get("method") or "GET").upper()
        status = int(rec.get("status") or 0)
        req_head = str(rec.get("req_head") if rec.get("req_head") is not None else (rec.get("req_header") or ""))
        resp_head = str(rec.get("resp_head") if rec.get("resp_head") is not None else (rec.get("resp_header") or ""))
        req_body_bytes = _to_bytes(rec.get("req_body"))
        resp_body_bytes = _to_bytes(rec.get("resp_body"))

        req_ver, req_headers = _parse_raw_headers(req_head)
        resp_ver, resp_headers = _parse_raw_headers(resp_head)

        parsed_url = urlsplit(url)
        query_string = [
            {"name": k, "value": v}
            for k, v in parse_qsl(parsed_url.query, keep_blank_values=True)
        ]

        req_mime = ""
        for h in req_headers:
            if h["name"].lower() == "content-type":
                req_mime = h["value"]
                break

        resp_mime = str(rec.get("content_type") or "")
        redirect_url = ""
        for h in resp_headers:
            lname = h["name"].lower()
            if not resp_mime and lname == "content-type":
                resp_mime = h["value"]
            elif lname == "location" and 300 <= status < 400:
                redirect_url = h["value"]

        try:
            status_text = http.HTTPStatus(status).phrase
        except ValueError:
            status_text = ""

        req_obj: dict[str, Any] = {
            "method": method,
            "url": url,
            "httpVersion": req_ver,
            "cookies": [],
            "headers": req_headers,
            "queryString": query_string,
            "headersSize": len(req_head.encode("utf-8")),
            "bodySize": len(req_body_bytes),
        }
        if req_body_bytes:
            ok_text, decoded_req = _is_utf8_text(req_body_bytes)
            if ok_text:
                req_obj["postData"] = {"mimeType": req_mime or "application/octet-stream", "text": decoded_req}
            else:
                req_obj["postData"] = {
                    "mimeType": req_mime or "application/octet-stream",
                    "text": base64.b64encode(req_body_bytes).decode("ascii"),
                    "encoding": "base64",
                }

        if resp_body_bytes:
            ok_resp, decoded_resp = _is_utf8_text(resp_body_bytes)
            if ok_resp:
                content_obj: dict[str, Any] = {
                    "size": len(resp_body_bytes),
                    "mimeType": resp_mime or "application/octet-stream",
                    "text": decoded_resp,
                }
            else:
                content_obj = {
                    "size": len(resp_body_bytes),
                    "mimeType": resp_mime or "application/octet-stream",
                    "text": base64.b64encode(resp_body_bytes).decode("ascii"),
                    "encoding": "base64",
                }
        else:
            content_obj = {
                "size": 0,
                "mimeType": resp_mime,
                "text": "",
            }

        resp_obj: dict[str, Any] = {
            "status": status,
            "statusText": status_text,
            "httpVersion": resp_ver,
            "cookies": [],
            "headers": resp_headers,
            "content": content_obj,
            "redirectURL": redirect_url,
            "headersSize": len(resp_head.encode("utf-8")),
            "bodySize": len(resp_body_bytes),
        }

        ts_source = rec.get("captured_at") if rec.get("captured_at") is not None else rec.get("ts")
        entries.append(
            {
                "startedDateTime": _format_iso_timestamp(ts_source),
                "time": 0,
                "request": req_obj,
                "response": resp_obj,
                "cache": {},
                "timings": {"send": 0, "wait": 0, "receive": 0},
            }
        )

    return {
        "log": {
            "version": "1.2",
            "creator": {"name": "DEADFALL", "version": "1.0"},
            "entries": entries,
        }
    }
