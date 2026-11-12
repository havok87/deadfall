from __future__ import annotations
import json
from fastapi import APIRouter, Depends, HTTPException, Query
from deadfall.db.connection import pool
from deadfall.db.records import decoded, insert, update, get
from deadfall.db.settings import get_setting
from deadfall.server.auth import require_auth

router = APIRouter(prefix="/api/notify", dependencies=[Depends(require_auth)])
SECRETS = {
    "dingtalk": ["webhook", "secret"],
    "feishu": ["webhook", "secret"],
    "wecom": ["webhook"],
    "webhook": ["url", "headers"],
    "telegram": ["bot_token"],
    "email": ["password"],
    "slack": ["webhook_url"],
    "http": ["url", "headers"],
}


def masked(row):
    row = decoded(row)
    row["secret_keys"] = SECRETS[row["kind"]]
    config = dict(row["config"])
    for key in row["secret_keys"]:
        if config.get(key):
            config[key] = "__masked__"
    row["config"] = config
    return row


def validate(data, previous=None):
    kind = data.get("kind")
    if kind not in SECRETS:
        raise HTTPException(400, "invalid channel kind")
    if not str(data.get("name", "")).strip():
        raise HTTPException(400, "channel name is required")
    if data.get("mode", "realtime") not in ("realtime", "digest"):
        raise HTTPException(400, "invalid delivery mode")
    rate = data.get("rate_per_min", 20)
    if not isinstance(rate, int) or isinstance(rate, bool) or rate < 0:
        raise HTTPException(400, "invalid rate limit")
    incoming = dict(data.get("config") or {})
    old = (previous or {}).get("config", {})
    is_masked = lambda v: isinstance(v, str) and v.startswith("__masked__")
    blank = lambda v: v is None or isinstance(v, str) and not v.strip()
    destinations = {
        "telegram": ["base_url"],
        "email": ["host", "port", "tls"],
        "webhook": ["url"],
        "http": ["url"],
        "slack": ["webhook_url"],
    }.get(kind, ["webhook"])
    changed = previous and (
        previous["kind"] != kind
        or any(
            key in incoming
            and not is_masked(incoming[key])
            and not (blank(incoming[key]) and blank(old.get(key)))
            and incoming[key] != old.get(key)
            for key in destinations
        )
    )
    for key in SECRETS[kind]:
        value = incoming.get(key)
        if not isinstance(value, str) and "__masked__" in json.dumps(value):
            raise HTTPException(400, f"{key}: submit the whole credential, not nested masking markers")
        if changed and (key not in incoming or is_masked(value)):
            raise HTTPException(400, "destination changed; provide or explicitly clear every credential")
        if not previous and is_masked(value):
            raise HTTPException(400, "masked values cannot create credentials")
    cfg = dict(old) if previous and previous["kind"] == kind else {}
    for key, value in incoming.items():
        if is_masked(value):
            continue
        if isinstance(value, str) and not value.strip():
            cfg.pop(key, None)
        else:
            cfg[key] = value
    required = {
        "dingtalk": ["webhook"],
        "feishu": ["webhook"],
        "wecom": ["webhook"],
        "webhook": ["url"],
        "telegram": ["bot_token", "chat_id"],
        "email": ["host", "from", "to"],
        "slack": ["webhook_url"],
        "http": ["url"],
    }[kind]
    if any(not cfg.get(k) for k in required):
        raise HTTPException(400, "missing channel configuration: " + ", ".join(required))
    if data.get("filter", {}).get("min_severity", "") not in ("", "low", "medium", "high", "critical", "info"):
        raise HTTPException(400, "invalid minimum severity")
    data["config"] = cfg
    return data


@router.get("/meta")
async def meta():
    stats = await pool().fetchrow(
        """SELECT (SELECT count(*) FROM notification_channels) AS channels,
        (SELECT count(*) FROM notification_channels WHERE enabled) AS channels_on,
        count(*) FILTER(WHERE state IN ('pending','sending')) AS pending,
        count(*) FILTER(WHERE state='failed') AS failed,
        count(*) FILTER(WHERE state='sent' AND sent_at>=date_trunc('day',now())) AS sent_today,
        greatest(0,coalesce(extract(epoch FROM (now()-min(created_at) FILTER(WHERE state='pending')))*1000,0))::bigint
            AS backlog_age_ms FROM notification_deliveries"""
    )
    return {
        "kinds": [{"kind": k, "default_rate_per_min": 20, "secret_keys": v} for k, v in SECRETS.items()],
        "enabled": await get_setting("notify.enabled", True),
        "public_base_url": await get_setting("notify.public_base_url", ""),
        "digest_interval_min": await get_setting("notify.digest_interval_min", 5),
        "defaults": {"digest_interval_min": 5},
        "stats": dict(stats),
    }


@router.get("/channels")
async def channels():
    return {"channels": [masked(r) for r in await pool().fetch("SELECT * FROM notification_channels ORDER BY id")]}


@router.post("/channels")
async def create(body: dict):
    data = {
        k: v
        for k, v in body.items()
        if k in ("name", "kind", "enabled", "mode", "config", "filter", "rate_per_min") and v is not None
    }
    validate(data)
    row = await insert("notification_channels", data)
    return {"id": row["id"]}


@router.patch("/channels/{ident}")
async def patch(ident: int, body: dict):
    old = await get("notification_channels", ident)
    if old is None:
        raise HTTPException(404, "channel not found")
    keys = ("name", "kind", "enabled", "mode", "config", "filter", "rate_per_min")
    data = {k: old[k] for k in keys}
    data.update({k: v for k, v in body.items() if k in keys and v is not None})
    # Validation needs the original partial update to distinguish omitted secrets
    # from explicitly supplied credentials when the destination changes.
    data["config"] = body.get("config") or {}
    await update("notification_channels", ident, validate(data, old))
    return {"ok": True}


@router.delete("/channels/{ident}")
async def delete(ident: int):
    result = await pool().execute("DELETE FROM notification_channels WHERE id=$1", ident)
    if result == "DELETE 0":
        raise HTTPException(404, "channel not found")
    return {"ok": True}


@router.post("/channels/{ident}/test")
async def test_channel(ident: int):
    row = await get("notification_channels", ident)
    if not row:
        raise HTTPException(404, "channel not found")
    import asyncio
    import time
    from deadfall.notify.notifier import build_channel, _render_payload
    from deadfall.notify.ssrf import is_safe_url

    config = row["config"]
    destination = config.get("url") or config.get("webhook") or config.get("webhook_url", "")
    if row["kind"] == "telegram":
        destination = config.get("base_url") or "https://api.telegram.org"
    if destination and not is_safe_url(destination):
        raise HTTPException(502, "blocked notification destination")
    payload = _render_payload(row["kind"], {
        "name": "DEADFALL notification test", "summary": "Notification channel test",
        "severity": "info", "test": True, "home_url": await get_setting("notify.public_base_url", ""),
    })
    started = time.monotonic()
    try:
        await asyncio.wait_for(build_channel(row["kind"], config).send(payload), timeout=15)
    except Exception as exc:
        raise HTTPException(502, f"Notification test failed: {exc}") from exc
    return {"ok": True, "latency_ms": int((time.monotonic() - started) * 1000)}


@router.get("/deliveries")
async def deliveries(
    channel_id: int | None = None, state: str = "", page: int = Query(0, ge=0), size: int = Query(50, ge=1, le=500)
):
    where = "($1::bigint IS NULL OR d.channel_id=$1) AND ($2='' OR d.state=$2)"
    total = await pool().fetchval(f"SELECT count(*) FROM notification_deliveries d WHERE {where}", channel_id, state)
    rows = await pool().fetch(
        f"""SELECT d.*,e.kind AS event_kind,e.finding_id::text,c.name AS channel_name,c.kind AS channel_kind,
        coalesce(e.snapshot->>'name',e.snapshot->>'vulnclass','') AS title,coalesce(e.snapshot->>'severity','') AS severity
        FROM notification_deliveries d JOIN notification_events e ON e.id=d.event_id JOIN notification_channels c ON c.id=d.channel_id
        WHERE {where} ORDER BY d.id DESC LIMIT $3 OFFSET $4""",
        channel_id,
        state,
        size,
        page * size,
    )
    return {"deliveries": [dict(r) for r in rows], "total": total}


@router.post("/deliveries/{ident}/retry")
async def retry(ident: int):
    result = await pool().execute(
        "UPDATE notification_deliveries SET state='pending',attempts=0,last_error='',next_attempt_at=now() WHERE id=$1 AND state IN ('failed','skipped')",
        ident,
    )
    if result == "UPDATE 0":
        raise HTTPException(400, "delivery cannot be retried")
    return {"ok": True}
