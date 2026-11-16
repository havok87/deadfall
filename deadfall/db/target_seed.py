"""Register explicitly named initial target assets without contacting the host."""

import ipaddress
import re
from urllib.parse import urlsplit


def target(text):
    url = re.search(r"https?://[^\s'\"<>]+", text, re.I)
    if url:
        try:
            value = urlsplit(url[0].rstrip(".,;)"))
            if value.hostname:
                return value.scheme.lower(), value.hostname.lower(), value.port or (443 if value.scheme.lower() == "https" else 80)
        except ValueError:
            return None
    match = re.search(r"\b((?:\d{1,3}\.){3}\d{1,3})(?::(\d{1,5}))?", text)
    if match:
        try:
            host = str(ipaddress.ip_address(match[1]))
        except ValueError:
            return None
        port = int(match[2] or 80)
    else:
        match = re.search(r"\b((?:[a-zA-Z0-9-]+\.)+[a-zA-Z]{2,})(?::(\d{1,5}))?", text)
        if not match:
            return None
        host, port = match[1].lower(), int(match[2] or 443)
    if not 1 <= port <= 65535:
        return None
    return ("https" if port in (443, 8443) else "http"), host, port


async def seed(conn, task, origin):
    from deadfall.db.asset_service import upsert_asset

    parsed = target(task["goal"] + "\n" + task["description"])
    if not parsed:
        return
    scheme, host, port = parsed
    gateways = await conn.fetch("SELECT base_url FROM llm_profiles")
    if any(urlsplit(row["base_url"] or "").hostname == host for row in gateways):
        return
    try:
        host = str(ipaddress.ip_address(host))
        data = {"type": "ip", "ip": host}
    except ValueError:
        authority = host + (f":{port}" if port != (443 if scheme == "https" else 80) else "")
        data = {"type": "service", "url": f"{scheme}://{authority}"}
    asset = await upsert_asset(data, task_id=task["id"], source="task", source_node_id=origin, connection=conn)
    await conn.execute("INSERT INTO exploration_anchors(node_id,asset_id) VALUES($1,$2) ON CONFLICT DO NOTHING", origin, asset["id"])
