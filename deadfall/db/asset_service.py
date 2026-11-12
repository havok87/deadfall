from __future__ import annotations

import ipaddress
import json
from urllib.parse import urlsplit, urlunsplit

from deadfall.db.companies import reattribute
from deadfall.db.connection import pool
from deadfall.db.records import columns, decoded


def normalized(data: dict) -> tuple[dict, str]:
    d = dict(data)
    typ = d.get("type")
    if typ not in {"root_domain", "subdomain", "ip", "app", "service", "endpoint"}:
        raise ValueError(f"unknown type: {typ}")
    if "description" in d:
        d["app_description"] = d.pop("description")
    if "service_ip" in d:
        d["ip"] = d.pop("service_ip") or d.get("ip")
    if d.get("domain"):
        d["domain"] = d["domain"].strip().rstrip(".").lower()
    if d.get("ip"):
        d["ip"] = str(ipaddress.ip_address(d["ip"]))
        if ":" not in d["ip"]:
            d["c_segment"] = ipaddress.ip_network(d["ip"] + "/24", strict=False)
    if d.get("url"):
        u = urlsplit(d["url"].strip())
        if u.scheme not in ("http", "https") or not u.hostname:
            raise ValueError("an absolute HTTP(S) URL is required")
        d["domain"] = u.hostname.lower() if not d.get("domain") else d["domain"]
        d["url"] = urlunsplit((u.scheme.lower(), u.netloc.lower(), u.path or "/", u.query, ""))
    if typ in ("root_domain", "subdomain"):
        if not d.get("domain"):
            raise ValueError("domain required")
        if typ == "root_domain":
            d["root_domain"] = d["domain"]
        conflict = (
            "(domain) WHERE type='root_domain'"
            if typ == "root_domain"
            else "(domain, COALESCE(record_type,'')) WHERE type='subdomain'"
        )
    elif typ == "ip":
        if not d.get("ip"):
            raise ValueError("ip required")
        conflict = "(ip) WHERE type='ip'"
    elif typ == "app":
        if not d.get("app_name"):
            raise ValueError("app_name required")
        if d.get("bundle_id"):
            conflict = "(bundle_id) WHERE type='app' AND bundle_id IS NOT NULL"
        else:
            d.pop("bundle_id", None)
            conflict = "(app_name) WHERE type='app' AND bundle_id IS NULL"
    elif typ == "endpoint":
        if not d.get("url"):
            raise ValueError("url required")
        d["method"] = (d.get("method") or "GET").upper()
        conflict = "(url,method) WHERE type='endpoint'"
    elif d.get("url"):
        d["service_type"] = "http"
        conflict = "(url) WHERE type='service' AND service_type='http'"
    else:
        if not (d.get("ip") or d.get("domain")) or not 1 <= int(d.get("port", 0)) <= 65535:
            raise ValueError("service requires ip/domain and port in 1..65535")
        d["service_type"] = "other"
        d.setdefault("service_name", "")
        conflict = (
            "(COALESCE(domain,''), COALESCE(ip,''), port, service_name) WHERE type='service' AND service_type='other'"
        )
    d.setdefault("extra", {})
    return d, conflict


async def upsert_asset(data: dict, task_id: int = 0, *, source="api", source_node_id=None, connection=None) -> dict:
    d, conflict = normalized(data)
    schema = await columns("assets")
    unknown = d.keys() - schema.keys()
    if unknown:
        raise ValueError("unknown asset fields: " + ", ".join(sorted(unknown)))
    for key in ("id", "created_at", "updated_at", "last_seen", "task_ids"):
        d.pop(key, None)
    d["task_ids"] = [task_id] if task_id else []
    for key in ("auth", "params", "open_ports"):
        if key in d:
            d[key] = [json.dumps(item) for item in d[key]]
    d["extra"] = json.dumps(d["extra"] or {})
    names = ",".join('"' + k + '"' for k in d)
    vals = ",".join(f"${i}" for i in range(1, len(d) + 1))
    sets = [f'"{k}"=EXCLUDED."{k}"' for k in d if k not in ("type", "task_ids", "company_id", "company_source")]
    sets += [
        "task_ids=ARRAY(SELECT DISTINCT unnest(assets.task_ids || EXCLUDED.task_ids))",
        "updated_at=now()",
        "last_seen=now()",
    ]

    async def save(conn):
        if task_id and not await conn.fetchval("SELECT id FROM tasks WHERE id=$1", task_id):
            raise ValueError("task not found")
        row = await conn.fetchrow(
            f"INSERT INTO assets ({names}) VALUES ({vals}) ON CONFLICT {conflict} DO UPDATE SET {','.join(sets)} RETURNING *",
            *d.values(),
        )
        await reattribute(conn, asset_id=row["id"])
        row = await conn.fetchrow("SELECT * FROM assets WHERE id=$1", row["id"])
        if task_id:
            await conn.execute(
                "UPDATE task_asset_links SET source=$3,source_summary=$4,source_node_id=$5 WHERE task_id=$1 AND asset_id=$2",
                task_id,
                row["id"],
                source,
                "registered via the asset API",
                source_node_id,
            )
        return decoded(row)

    if connection is not None:
        return await save(connection)
    async with pool().acquire() as conn, conn.transaction():
        return await save(conn)
