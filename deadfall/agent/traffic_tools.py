"""Read-only tools for recorded traffic. These never contact a target."""

from __future__ import annotations
import ipaddress
import json
from urllib.parse import urlsplit
from deadfall.agent.tools import Tool


def normalize_host(raw):
    raw = raw.strip()
    if not raw:
        raise ValueError("host is required")
    try:
        address = ipaddress.ip_address(raw)
        return str(address), None
    except ValueError:
        pass
    parsed = urlsplit(raw if "://" in raw else "//" + raw)
    if not parsed.hostname or parsed.username or parsed.password:
        raise ValueError("invalid host")
    try:
        port = parsed.port
    except ValueError:
        raise ValueError("invalid host port") from None
    host = parsed.hostname.lower().rstrip(".")
    if any(c.isspace() for c in host):
        raise ValueError("invalid host")
    return host, port


def tools(store=None):
    def get_store():
        if store is not None:
            return store
        from deadfall.server.routes_traffic import _get_store

        return _get_store()

    async def search(p):
        host, port = normalize_host(p.get("host", ""))
        body = p.get("body_contains", "").strip()
        if body and len(body) < 3:
            raise ValueError("body keyword needs at least 3 characters")
        limit = int(p.get("limit") or 3)
        limit = 3 if limit <= 0 else min(10, limit)
        page = max(0, int(p.get("page") or 0))
        result = await get_store().query(
            host=host, exact_host=True, port=port, path=p.get("contains", ""), body=body, page=page + 1, size=limit
        )
        return json.dumps(
            {
                "exchanges": [
                    {k: r[k] for k in ("id", "method", "url", "status", "resp_len")} for r in result["exchanges"]
                ],
                "page": page,
                "limit": limit,
                "total": result["total"],
            }
        )

    async def get(p):
        from deadfall.traffic.store import decode_http_body

        row = await get_store().get(p.get("id", ""))
        if row is None:
            raise ValueError("traffic exchange not found")
        offset = max(0, int(p.get("offset") or 0))
        length = int(p.get("length") or 8192)
        length = 8192 if length <= 0 else min(8192, length)
        for role in ("req", "resp"):
            orig_raw = await get_store().body(row["id"], role) or b""
            raw = orig_raw
            if role == "resp":
                raw, enc = decode_http_body(row.get("resp_head", ""), orig_raw)
                if enc:
                    row["resp_content_encoding"] = enc
            binary = b"\0" in raw[:512]
            if len(orig_raw) > length or len(raw) > length or binary:
                import hashlib

                digest = hashlib.sha256(orig_raw).hexdigest()
                path = get_store().blob_path(digest)
                if path.exists():
                    row[role + "_blob"] = digest
            chunk = raw[offset:offset + length]
            text = ""
            if not binary:
                try:
                    text = chunk.decode("utf-8")
                except UnicodeDecodeError as exc:
                    if exc.reason == "unexpected end of data" and exc.start:
                        # Keep the next offset at the start of the split codepoint.
                        chunk = chunk[:exc.start]
                        text = chunk.decode("utf-8")
                    else:
                        binary = True
            row[role + "_body"] = text if not binary else "[binary body]"
            row[role + "_offset"] = offset
            row[role + "_next_offset"] = min(len(raw), offset + len(chunk))
            row[role + "_truncated"] = offset + len(chunk) < len(raw)
            if binary:
                import base64

                row[role + "_body_base64"] = base64.b64encode(chunk).decode()
        return json.dumps(row, default=str)

    async def blob(p):
        path = get_store().blob_path(p.get("hash", ""))
        if not path.is_file():
            raise ValueError("traffic blob not found")
        total = path.stat().st_size
        offset = max(0, int(p.get("offset") or 0))
        length = int(p.get("length") or 8192)
        length = 8192 if length <= 0 else min(8192, length)
        with path.open("rb") as f:
            # UTF-8 validity is determined from the original body; clip incomplete edge codepoints.
            head = f.read(512)
            f.seek(offset)
            raw = f.read(length)
        binary = b"\0" in head
        if not binary:
            try:
                head.decode("utf-8")
            except UnicodeDecodeError as exc:
                binary = exc.reason != "unexpected end of data"
        result = {
            "hash": p["hash"],
            "offset": offset,
            "length": len(raw),
            "total": total,
            "next_offset": min(total, offset + len(raw)),
            "binary": binary,
        }
        if binary:
            import base64

            result["base64"] = base64.b64encode(raw).decode()
        else:
            result["text"] = raw.decode("utf-8", "ignore")
        return json.dumps(result)

    async def messages(p):
        ident = p.get("id") or p.get("exchange") or ""
        if not await get_store().get(ident):
            raise ValueError("traffic exchange not found")
        direction = (p.get("direction") or "").strip()
        if direction and direction not in ("c2s", "s2c", "meta"):
            raise ValueError("direction must be c2s or s2c")
        result = await get_store().stream_messages(
            ident,
            offset=max(0, int(p.get("offset") or 0)),
            limit=min(50, max(1, int(p.get("limit") or 20))),
            preview=1024,
            direction=direction,
        )
        return json.dumps(result)

    specs = [
        (
            "traffic_messages",
            "Read saved WebSocket/SSE messages without contacting a target. Ordered pages of up to 50 "
            "messages, 1024-byte previews; use traffic_blob with the blob hash for the remaining captured payload.",
            {
                "id": {"type": "string"},
                "offset": {"type": "integer"},
                "limit": {"type": "integer"},
                "direction": {"type": "string", "enum": ["c2s", "s2c"]},
            },
            ["id"],
            messages,
        ),
        (
            "traffic_search",
            "Search recorded traffic for a required host; inspect each match with traffic_get.",
            {
                "host": {"type": "string"},
                "contains": {"type": "string"},
                "body_contains": {"type": "string"},
                "page": {"type": "integer"},
                "limit": {"type": "integer"},
            },
            ["host"],
            search,
        ),
        (
            "traffic_get",
            "Read recorded request/response bodies in pages of at most 8192 bytes. "
            "Pass req_next_offset or resp_next_offset as offset to read that body's next page, "
            "including inline bodies. Binary or misaligned UTF-8 pages expose *_body_base64. "
            "Spilled bodies also expose hashes for traffic_blob.",
            {"id": {"type": "string"}, "offset": {"type": "integer"}, "length": {"type": "integer"}},
            ["id"],
            get,
        ),
        (
            "traffic_blob",
            "Read at most 8192 bytes of a recorded blob without contacting a target.",
            {"hash": {"type": "string"}, "offset": {"type": "integer"}, "length": {"type": "integer"}},
            ["hash"],
            blob,
        ),
    ]
    return [
        Tool(name=n, description=d, input_schema={"type": "object", "properties": p, "required": r}, execute=f)
        for n, d, p, r, f in specs
    ]
