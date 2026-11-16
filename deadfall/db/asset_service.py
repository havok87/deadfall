from __future__ import annotations

import ipaddress
import json
from urllib.parse import urlsplit

from deadfall.db.companies import reattribute
from deadfall.db.asset_normalize import normalize_url, root_domain, url_keys
from deadfall.db.sanitize import value as sanitize
from deadfall.db.connection import pool
from deadfall.db.records import columns, decoded


def normalized(data: dict) -> tuple[dict, str]:
    d = sanitize(dict(data))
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
        d["c_segment"] = ipaddress.ip_network(d["ip"] + ("/48" if ":" in d["ip"] else "/24"), strict=False)
    if d.get("url") and typ in ("service", "endpoint"):
        d["url"] = normalize_url(d["url"])
        u = urlsplit(d["url"])
        d["domain"] = u.hostname.lower()
        d["port"] = u.port or (443 if u.scheme == "https" else 80)
        d["service_name"] = u.scheme.upper()
        try:
            address = str(ipaddress.ip_address(d["domain"]))
            if not d.get("ip"):
                d["ip"] = address
        except ValueError:
            pass
    if d.get("domain"):
        d["root_domain"] = root_domain(d["domain"])
    if typ == "subdomain":
        d["record_type"] = (d.get("record_type") or "").strip().upper()
        if d["record_type"] in ("A", "AAAA"):
            for raw in d.get("record_value", []):
                for part in raw.split(","):
                    try:
                        address = str(ipaddress.ip_address(part.strip()))
                    except ValueError:
                        continue
                    if not d.get("ip"):
                        d["ip"] = address
    if d.get("ip"):
        d["c_segment"] = ipaddress.ip_network(d["ip"] + ("/48" if ":" in d["ip"] else "/24"), strict=False)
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
        d["service_name"] = (d.get("service_name") or "").strip().lower()
        if not d["service_name"]:
            raise ValueError("service_name required")
        conflict = (
            "(COALESCE(domain,''), COALESCE(ip,''), port, service_name) WHERE type='service' AND service_type='other'"
        )
    if d.get("company_id") is not None:
        d["company_source"] = "explicit"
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
    sets = []
    for k in d:
        if k in ("type", "task_ids", "company_id", "company_source"):
            continue
        if k in ("auth", "params", "technologies", "record_value", "bound_domains"):
            sets.append(f""" "{k}"=ARRAY(SELECT DISTINCT unnest(COALESCE(assets."{k}",'{{}}') || EXCLUDED."{k}")) """)
        elif k == "open_ports":
            sets.append(
                "open_ports=ARRAY(SELECT DISTINCT ON ((elem->>'port')::int) elem FROM unnest(assets.open_ports || EXCLUDED.open_ports) elem ORDER BY (elem->>'port')::int,CASE WHEN coalesce(elem->>'service','')<>'' THEN 0 ELSE 1 END)"
            )
        elif k == "extra":
            sets.append("extra=assets.extra || EXCLUDED.extra")
        elif schema[k]["data_type"] in ("text", "character varying"):
            sets.append(f""" "{k}"=COALESCE(NULLIF(EXCLUDED."{k}",''),assets."{k}") """)
        else:
            sets.append(f'"{k}"=COALESCE(EXCLUDED."{k}",assets."{k}")')
    if "company_id" in d:
        sets += [
            "company_id=CASE WHEN assets.company_source='explicit' AND assets.company_id IS NOT NULL THEN assets.company_id ELSE EXCLUDED.company_id END",
            "company_source=CASE WHEN assets.company_source='explicit' AND assets.company_id IS NOT NULL THEN 'explicit' ELSE EXCLUDED.company_source END",
        ]
    sets += [
        "task_ids=ARRAY(SELECT DISTINCT unnest(assets.task_ids || EXCLUDED.task_ids))",
        "updated_at=now()",
        "last_seen=now()",
    ]

    async def save(conn):
        if task_id:
            from deadfall.db.lifecycle import lock_task

            await lock_task(conn, task_id)
        await conn.execute("SELECT pg_advisory_xact_lock(7337741003)")
        if d.get("url") and d["type"] in ("service", "endpoint"):
            # Reuse the stored spelling so ON CONFLICT updates the original ID
            # and keeps its anchors, findings and task associations intact.
            existing_url = await conn.fetchval(
                "SELECT url FROM assets WHERE type=$1 AND url=ANY($2::text[]) "
                "AND (($1='service' AND service_type='http') OR ($1='endpoint' AND method=$3)) "
                "ORDER BY id LIMIT 1 FOR UPDATE",
                d["type"], url_keys(d["url"]), d.get("method"),
            )
            if existing_url is not None:
                d["url"] = existing_url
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
        result = decoded(row)
        typ = result["type"]
        host = result.get("domain")
        root = result.get("root_domain")
        derived = []
        if typ in ("subdomain", "service", "endpoint") and host:
            try:
                ipaddress.ip_address(host)
            except ValueError:
                if root:
                    derived.append({"type": "root_domain", "domain": root})
                if typ != "subdomain" and host != root:
                    derived.append({"type": "subdomain", "domain": host})
        addresses = []
        if typ == "subdomain" and d.get("record_type") in ("A", "AAAA"):
            for raw in d.get("record_value", []):
                for part in raw.split(","):
                    try:
                        addresses.append(str(ipaddress.ip_address(part.strip())))
                    except ValueError:
                        pass
        elif typ in ("service", "endpoint") and result.get("ip"):
            addresses.append(result["ip"])
        for address in dict.fromkeys(addresses):
            item = {"type": "ip", "ip": address, "bound_domains": [host] if host else []}
            if result.get("port"):
                item["open_ports"] = [{"port": result["port"], "service": result.get("service_name") or ""}]
            derived.append(item)
        for item in derived:
            await upsert_asset(item, task_id=task_id, source=source, source_node_id=source_node_id, connection=conn)
        return result

    if connection is not None:
        return await save(connection)
    async with pool().acquire() as conn, conn.transaction():
        return await save(conn)


async def delete_by_host(host):
    host = host.strip().lower().rstrip(".")
    if not host or any(c in host for c in "* /\t\n"):
        raise ValueError("exact host required")
    async with pool().acquire() as conn, conn.transaction():
        await conn.execute("SELECT pg_advisory_xact_lock(7337741003)")
        root = await conn.fetchval("SELECT 1 FROM assets WHERE type='root_domain' AND domain=$1", host)
        rows = await conn.fetch(
            "DELETE FROM assets WHERE lower(domain)=$1 OR ip=$1 OR ($2::boolean AND (root_domain=$1 OR lower(domain) LIKE '%.'||$1)) RETURNING type",
            host,
            bool(root),
        )
        from collections import Counter

        return dict(Counter(r["type"] for r in rows))


async def update_asset(asset_id, fields):
    """Keep an edited asset's identity normalized without changing its row ID."""
    from deadfall.db.records import update

    async with pool().acquire() as conn, conn.transaction():
        await conn.execute("SELECT pg_advisory_xact_lock(7337741003)")
        old = decoded(await conn.fetchrow("SELECT * FROM assets WHERE id=$1 FOR UPDATE", asset_id))
        if old is None:
            return None
        data, _ = normalized({**old, **fields})
        selected = set(fields)
        if selected & {"type", "domain", "ip", "url", "port", "service_name"}:
            selected |= {
                "domain",
                "root_domain",
                "ip",
                "c_segment",
                "url",
                "port",
                "service_name",
                "service_type",
                "method",
            }
        patch = {key: data[key] for key in selected if key in data}
        if "company_id" in fields:
            patch["company_source"] = "explicit" if fields["company_id"] is not None else None
        await update("assets", asset_id, patch, connection=conn)
        await reattribute(conn, asset_id=asset_id)
        return decoded(await conn.fetchrow("SELECT * FROM assets WHERE id=$1", asset_id))
