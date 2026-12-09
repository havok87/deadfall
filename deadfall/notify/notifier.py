from __future__ import annotations

import asyncio
import json
import logging
import time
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
    from deadfall.notify.render import pack_payload

    limits = snapshot.get("_render_limits", {})
    return pack_payload(kind, snapshot, limits.get("summary", 120), limits.get("assets", 3))[0]


def build_channel(kind: str, config: dict[str, Any]) -> Channel:
    from deadfall.notify.channels import validate_config

    validate_config(kind, config)
    builders: dict[str, Any] = {
        "webhook": lambda c: WebhookChannel(
            url=c["url"],
            headers=c.get("headers"),
            body_template=c.get("body_template"),
            method=c.get("method", "POST"),
            content_type=c.get("content_type", "application/json"),
        ),
        "slack": lambda c: SlackChannel(webhook_url=c.get("webhook") or c.get("webhook_url", "")),
        "telegram": lambda c: TelegramChannel(
            bot_token=c["bot_token"],
            chat_id=c["chat_id"],
            base_url=c.get("base_url", ""),
            message_thread_id=c.get("message_thread_id"),
        ),
        "dingtalk": lambda c: DingTalkChannel(
            webhook_url=c.get("webhook") or c.get("webhook_url", ""), secret=c.get("secret")
        ),
        "feishu": lambda c: FeishuChannel(
            webhook_url=c.get("webhook") or c.get("webhook_url", ""), secret=c.get("secret")
        ),
        "wecom": lambda c: WeComChannel(webhook_url=c.get("webhook") or c.get("webhook_url", "")),
        "email": lambda c: EmailChannel(
            host=c["host"],
            port=c.get("port", 465 if c.get("tls", c.get("use_tls", True)) else 25),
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


def _digest_title(snapshots: list[dict[str, Any]]) -> str:
    broadcasts = sum(1 for s in snapshots if s.get("kind") == "exploration_broadcast")
    findings = len(snapshots) - broadcasts
    if findings and broadcasts:
        return f"{findings} findings, {broadcasts} exploration updates"
    if broadcasts:
        return f"{broadcasts} exploration updates"
    return f"{len(snapshots)} findings"


def _parse_json(val: Any) -> Any:
    if isinstance(val, (dict, list)):
        return val
    return json.loads(val)


@dataclass
class Notifier:
    _task: asyncio.Task | None = None
    _rate_tracker: dict[int, tuple[float, float]] = field(default_factory=dict)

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
                "SELECT * FROM notification_events WHERE NOT fanned_out ORDER BY id LIMIT 200 FOR UPDATE SKIP LOCKED"
            )
            channels = await conn.fetch("SELECT * FROM notification_channels WHERE enabled")
            for event in events:
                try:
                    snapshot = _parse_json(event["snapshot"])
                    if not isinstance(snapshot, dict):
                        raise ValueError("snapshot must be object")
                except (ValueError, TypeError):
                    snapshot = {}
                snapshot["kind"] = event["kind"]
                for channel in channels:
                    try:
                        filters = _parse_json(channel["filter"])
                        if not isinstance(filters, dict):
                            filters = {}
                    except (ValueError, TypeError):
                        filters = {}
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
        tokens, last = self._rate_tracker.get(channel_id, (float(rate_per_min), now))
        tokens = min(float(rate_per_min), tokens + max(0, now - last) * rate_per_min / 60)
        allowed = tokens + 1e-9 >= 1
        self._rate_tracker[channel_id] = (tokens - 1 if allowed else tokens, now)
        return allowed

    async def _settle(self, delivery, state, error="", delay=0, undo_attempt=False):
        from deadfall.notify.transport import safe_error

        await pool().execute(
            """UPDATE notification_deliveries SET state=$1,last_error=$2,
            next_attempt_at=now()+$3::int*interval '1 second',
            sent_at=CASE WHEN $1='sent' THEN now() ELSE sent_at END,
            attempts=attempts-$4::int
            WHERE id=$5 AND state='sending' AND attempts=$6""",
            state,
            safe_error(error),
            delay,
            int(undo_attempt),
            delivery["id"],
            delivery["attempts"] + 1,
        )

    async def _deliver_pending(self):
        from deadfall.db.settings import get_setting
        from deadfall.notify.transport import DeliveryError

        if not await get_setting("notify.enabled", True):
            return
        p = pool()
        await p.execute(
            "UPDATE notification_deliveries d SET state='skipped',last_error='channel disabled' FROM notification_channels c WHERE c.id=d.channel_id AND NOT c.enabled AND d.state IN ('pending','sending')"
        )
        await p.execute(
            "UPDATE notification_deliveries SET state='failed',last_error='delivery retry budget exhausted' WHERE state IN ('pending','sending') AND attempts>=3 AND next_attempt_at<=now()"
        )
        channels = await p.fetch("SELECT * FROM notification_channels WHERE enabled")
        for initial_channel in channels:
            for _ in range(1 if initial_channel["mode"] == "digest" else 5):
                channel = initial_channel
                digest = channel["mode"] == "digest"
                minutes = int(await get_setting("notify.digest_interval_min", 30)) if digest else 0
                due = await p.fetchval(
                    """SELECT min(created_at)<=now()-$2::int*interval '1 minute' FROM notification_deliveries
                    WHERE channel_id=$1 AND state IN ('pending','sending') AND attempts<3 AND next_attempt_at<=now()""",
                    channel["id"],
                    minutes,
                )
                if not due or not self._check_rate(channel["id"], channel["rate_per_min"]):
                    break
                async with p.acquire() as conn, conn.transaction():
                    channel = await conn.fetchrow(
                        "SELECT * FROM notification_channels WHERE id=$1 FOR UPDATE", channel["id"]
                    )
                    if not channel or not channel["enabled"]:
                        break
                    rows = await conn.fetch(
                        """SELECT * FROM notification_deliveries WHERE channel_id=$1 AND state IN ('pending','sending')
                        AND attempts<3 AND next_attempt_at<=now() ORDER BY id LIMIT $2 FOR UPDATE SKIP LOCKED""",
                        channel["id"],
                        500 if digest else 1,
                    )
                    if not rows:
                        break
                    ids = [row["id"] for row in rows]
                    await conn.execute(
                        """UPDATE notification_deliveries SET state='sending',attempts=attempts+1,
                        next_attempt_at=now()+interval '3 minutes',batch_id=COALESCE(batch_id,$2)
                        WHERE id=ANY($1::bigint[])""",
                        ids,
                        ids[0] if digest else None,
                    )
                active_rows, snapshots = [], []
                try:
                    cfg = _parse_json(channel["config"])
                    base = await get_setting("notify.public_base_url", "")
                    for delivery in rows:
                        event = await p.fetchrow("SELECT * FROM notification_events WHERE id=$1", delivery["event_id"])
                        try:
                            snapshot = _parse_json(event["snapshot"])
                            if not isinstance(snapshot, dict):
                                raise ValueError("snapshot must be object")
                            snapshot = dict(snapshot)
                        except (ValueError, TypeError):
                            await self._settle(delivery, "failed", "event snapshot could not be parsed")
                            continue
                        snapshot["kind"] = event["kind"]
                        snapshot["finding_id"] = event["finding_id"]
                        if base and event["finding_id"]:
                            snapshot["url"] = (
                                base.rstrip("/") + "/function/findings?finding=" + str(event["finding_id"])
                            )
                        elif base and event["kind"] == "exploration_broadcast" and snapshot.get("task_id"):
                            snapshot["url"] = (
                                base.rstrip("/")
                                + "/function/tasks/detail?id="
                                + str(snapshot["task_id"])
                                + "&tab=broadcast"
                            )
                        if snapshot.get("asset_ids") and not snapshot.get("assets"):
                            assets = await p.fetch(
                                "SELECT * FROM assets WHERE id=ANY($1::bigint[])",
                                [int(v) for v in snapshot["asset_ids"]],
                            )
                            snapshot["assets"] = [dict(asset) for asset in assets]
                        snapshot["home_url"] = base
                        snapshots.append(snapshot)
                        active_rows.append(delivery)
                    if not snapshots:
                        continue
                    snapshot = (
                        snapshots[0] if not digest else {"name": _digest_title(snapshots), "findings": snapshots}
                    )
                    snapshot["_render_limits"] = {
                        "summary": int(await get_setting("notify.summary_max_runes", 120)),
                        "assets": int(await get_setting("notify.assets_max_shown", 3)),
                    }
                    payload = _render_payload(channel["kind"], snapshot)
                    for key in ("text", "html", "summary", "evidence"):
                        if isinstance(payload.get(key), str):
                            payload[key] = redact(payload[key])
                    result = await asyncio.wait_for(build_channel(channel["kind"], cfg).send(payload), timeout=30)
                    kept = payload["count"] if result is None else int(result)
                    if kept <= 0:
                        raise DeliveryError("channel did not deliver any items")
                    for delivery in active_rows[:kept]:
                        await self._settle(delivery, "sent")
                    for delivery in active_rows[kept:]:
                        await self._settle(delivery, "pending", undo_attempt=True)
                except asyncio.CancelledError:
                    for delivery in rows:
                        await self._settle(delivery, "pending", undo_attempt=True)
                    raise
                except Exception as exc:
                    for delivery in active_rows or rows:
                        attempts = delivery["attempts"] + 1
                        delay = max((1, 5, 30)[min(attempts - 1, 2)], getattr(exc, "retry_after", 0))
                        await self._settle(
                            delivery,
                            "failed" if attempts >= 3 or getattr(exc, "permanent", False) else "pending",
                            str(exc),
                            delay,
                        )
