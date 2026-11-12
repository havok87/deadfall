from __future__ import annotations

import asyncio
import json
import logging
import time
from collections import defaultdict
from dataclasses import dataclass, field
from typing import Any

from deadfall.db.connection import pool
from deadfall.notify.channels import (
    Channel,
    DingTalkChannel,
    EmailChannel,
    FeishuChannel,
    HTTPChannel,
    SlackChannel,
    TelegramChannel,
    WebhookChannel,
    WeComChannel,
)
from deadfall.notify.filter import matches_filter
from deadfall.notify.mask import redact
from deadfall.notify.render import render_html, render_markdown, render_text
from deadfall.notify.ssrf import is_safe_url

log = logging.getLogger("deadfall.notify")

_RENDER_FORMAT: dict[str, str] = {
    "slack": "markdown",
    "telegram": "markdown",
    "email": "html",
    "dingtalk": "text",
    "feishu": "text",
    "wecom": "text",
    "webhook": "text",
    "http": "text",
}


def _render_payload(kind: str, snapshot: dict[str, Any]) -> dict[str, Any]:
    fmt = _RENDER_FORMAT.get(kind, "text")
    if fmt == "html":
        snapshot["html"] = render_html(snapshot)
        snapshot["text"] = render_text(snapshot)
    elif fmt == "markdown":
        snapshot["text"] = render_markdown(snapshot)
    else:
        snapshot["text"] = render_text(snapshot)
    return snapshot


def build_channel(kind: str, config: dict[str, Any]) -> Channel:
    builders: dict[str, Any] = {
        "webhook": lambda c: WebhookChannel(
            url=c["url"],
            headers=c.get("headers"),
            body_template=c.get("body_template"),
            method=c.get("method", "POST"),
        ),
        "slack": lambda c: SlackChannel(webhook_url=c.get("webhook") or c.get("webhook_url", "")),
        "telegram": lambda c: TelegramChannel(bot_token=c["bot_token"], chat_id=c["chat_id"], base_url=c.get("base_url", "")),
        "dingtalk": lambda c: DingTalkChannel(
            webhook_url=c.get("webhook") or c.get("webhook_url", ""), secret=c.get("secret")
        ),
        "feishu": lambda c: FeishuChannel(
            webhook_url=c.get("webhook") or c.get("webhook_url", ""), secret=c.get("secret")
        ),
        "wecom": lambda c: WeComChannel(webhook_url=c.get("webhook") or c.get("webhook_url", "")),
        "email": lambda c: EmailChannel(
            host=c["host"],
            port=c.get("port", 587),
            username=c.get("username", ""),
            password=c.get("password", ""),
            from_addr=c.get("from") or c.get("from_addr", ""),
            to_addrs=c.get("to") or c.get("to_addrs", []),
            use_tls=c.get("tls", c.get("use_tls", True)),
        ),
        "http": lambda c: HTTPChannel(
            url=c["url"],
            method=c.get("method", "POST"),
            headers=c.get("headers"),
            body_template=c.get("body_template"),
        ),
    }
    builder = builders.get(kind)
    if builder is None:
        raise ValueError(f"unknown channel kind: {kind}")
    return builder(config)


def _parse_json(val: Any) -> Any:
    if isinstance(val, (dict, list)):
        return val
    return json.loads(val)


@dataclass
class Notifier:
    _task: asyncio.Task | None = None
    _rate_tracker: dict[int, list[float]] = field(default_factory=lambda: defaultdict(list))

    async def start(self) -> None:
        self._task = asyncio.create_task(self._loop())
        log.info("notification dispatcher started")

    async def stop(self) -> None:
        if self._task and not self._task.done():
            self._task.cancel()
            try:
                await self._task
            except asyncio.CancelledError:
                pass

    async def _loop(self) -> None:
        while True:
            try:
                await self._fan_out()
                await self._deliver_pending()
            except asyncio.CancelledError:
                raise
            except Exception:
                log.exception("notification loop error")
            await asyncio.sleep(2)

    async def _fan_out(self) -> None:
        from deadfall.db.settings import get_setting

        if not await get_setting("notify.enabled", True):
            return
        async with pool().acquire() as conn, conn.transaction():
            events = await conn.fetch(
                "SELECT * FROM notification_events WHERE NOT fanned_out ORDER BY id LIMIT 50 FOR UPDATE SKIP LOCKED"
            )
            channels = await conn.fetch("SELECT * FROM notification_channels WHERE enabled")
            for event in events:
                snapshot = _parse_json(event["snapshot"])
                for channel in channels:
                    filters = _parse_json(channel["filter"])
                    if event["kind"] == "finding_status_changed" and (
                        channel["mode"] == "digest" or not filters.get("on_status_change")
                    ):
                        continue
                    if not matches_filter(snapshot, filters):
                        continue
                    await conn.execute(
                        "INSERT INTO notification_deliveries(event_id,channel_id) VALUES($1,$2)",
                        event["id"],
                        channel["id"],
                    )
                await conn.execute("UPDATE notification_events SET fanned_out=true WHERE id=$1", event["id"])

    def _check_rate(self, channel_id, rate_per_min):
        if rate_per_min <= 0:
            return True
        now = time.monotonic()
        window = [t for t in self._rate_tracker[channel_id] if t > now - 60]
        self._rate_tracker[channel_id] = window
        if len(window) >= rate_per_min:
            return False
        window.append(now)
        return True

    async def _deliver_pending(self):
        from deadfall.db.settings import get_setting

        if not await get_setting("notify.enabled", True):
            return
        p = pool()
        await p.execute(
            "UPDATE notification_deliveries d SET state='skipped',last_error='channel disabled' FROM notification_channels c WHERE c.id=d.channel_id AND NOT c.enabled AND d.state='pending'"
        )
        channels = await p.fetch("SELECT * FROM notification_channels WHERE enabled")
        for channel in channels:
            digest = channel["mode"] == "digest"
            minutes = int(await get_setting("notify.digest_interval_min", 5)) if digest else 0
            count = await p.fetchval(
                "SELECT count(*) FROM notification_deliveries WHERE channel_id=$1 AND state IN ('pending','sending') AND next_attempt_at<=now() AND created_at<=now()-$2::int*interval '1 minute'",
                channel["id"],
                minutes,
            )
            if not count or not self._check_rate(channel["id"], channel["rate_per_min"]):
                continue
            async with p.acquire() as conn, conn.transaction():
                rows = await conn.fetch(
                    "SELECT * FROM notification_deliveries WHERE channel_id=$1 AND state IN ('pending','sending') AND next_attempt_at<=now() AND created_at<=now()-$2::int*interval '1 minute' ORDER BY id LIMIT $3 FOR UPDATE SKIP LOCKED",
                    channel["id"],
                    minutes,
                    50 if digest else 1,
                )
                ids = [r["id"] for r in rows]
                if not ids:
                    continue
                await conn.execute(
                    "UPDATE notification_deliveries SET state='sending',attempts=attempts+1,next_attempt_at=now()+interval '2 minutes',batch_id=$2 WHERE id=ANY($1::bigint[])",
                    ids,
                    ids[0] if digest else None,
                )
            try:
                cfg = _parse_json(channel["config"])
                destination = cfg.get("url") or cfg.get("webhook") or cfg.get("webhook_url", "")
                if channel["kind"] == "telegram":
                    destination = cfg.get("base_url") or "https://api.telegram.org"
                if destination and not is_safe_url(destination):
                    raise ValueError("blocked notification destination")
                snapshots = []
                for delivery in rows:
                    event = await p.fetchrow("SELECT * FROM notification_events WHERE id=$1", delivery["event_id"])
                    snapshot = _parse_json(event["snapshot"])
                    base = await get_setting("notify.public_base_url", "")
                    if base and event["finding_id"]:
                        snapshot["url"] = base.rstrip("/") + "/function/findings?finding=" + str(event["finding_id"])
                    snapshot["home_url"] = base
                    snapshots.append(snapshot)
                snapshot = (
                    snapshots[0]
                    if not digest
                    else {
                        "name": f"{len(snapshots)} findings",
                        "summary": "\n\n".join(render_text(v) for v in snapshots),
                        "findings": snapshots,
                    }
                )
                payload = _render_payload(channel["kind"], snapshot)
                for key in ("text", "html", "summary", "evidence"):
                    if isinstance(payload.get(key), str):
                        payload[key] = redact(payload[key])
                await asyncio.wait_for(build_channel(channel["kind"], cfg).send(payload), timeout=30)
                await p.execute(
                    "UPDATE notification_deliveries SET state='sent',sent_at=now(),last_error='' WHERE id=ANY($1::bigint[])",
                    ids,
                )
            except asyncio.CancelledError:
                await p.execute(
                    "UPDATE notification_deliveries SET state='pending',next_attempt_at=now() WHERE id=ANY($1::bigint[])",
                    ids,
                )
                raise
            except Exception as exc:
                for delivery in rows:
                    attempts = delivery["attempts"] + 1
                    delay = (1, 2, 5, 10, 30)[min(attempts - 1, 4)]
                    await p.execute(
                        "UPDATE notification_deliveries SET state=$1,last_error=$2,next_attempt_at=now()+$3::int*interval '1 minute' WHERE id=$4",
                        "failed" if attempts >= 6 else "pending",
                        str(exc)[:2000],
                        delay,
                        delivery["id"],
                    )
