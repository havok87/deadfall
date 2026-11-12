"""Evidence snapshot identities shared with upstream's TrafficSnapshotID."""

import hashlib
import json


def normalize_snapshot(snapshot: dict) -> dict:
    result = dict(snapshot)
    for key in ("source_traffic_id", "url", "method", "content_type", "req_head", "resp_head"):
        result[key] = str(result.get(key) or "").replace("\x00", "").encode("utf-8", "replace").decode("utf-8")
    return result


def snapshot_id(snapshot: dict) -> str:
    value = normalize_snapshot(snapshot)
    # Go encoding/json uses struct declaration order, omits empty head fields,
    # includes the zero CreatedAt value, and escapes HTML-sensitive characters.
    canonical = {
        "id": "", "source_traffic_id": value["source_traffic_id"],
        "captured_at": int(value.get("captured_at") or 0), "url": value["url"],
        "method": value["method"], "status": int(value.get("status") or 0), "content_type": value["content_type"],
    }
    for key in ("req_head", "resp_head"):
        if value[key]:
            canonical[key] = value[key]
    canonical.update(
        req_hash=value.get("req_hash", ""), resp_hash=value.get("resp_hash", ""),
        req_len=int(value.get("req_len") or 0), resp_len=int(value.get("resp_len") or 0),
        created_at="0001-01-01T00:00:00Z",
    )
    raw = json.dumps(canonical, separators=(",", ":"), ensure_ascii=False)
    for character, escape in (("&", "\\u0026"), ("<", "\\u003c"), (">", "\\u003e"), ("\u2028", "\\u2028"), ("\u2029", "\\u2029")):
        raw = raw.replace(character, escape)
    return hashlib.sha256(raw.encode()).hexdigest()
