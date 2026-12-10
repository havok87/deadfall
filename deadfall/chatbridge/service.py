"""Background Telegram long-poll bridge service (PARITY-032)."""

from __future__ import annotations

import asyncio
import json
import logging
from typing import Any

from deadfall.chatbridge.commands import (
    READ_ONLY_COMMANDS,
    format_approvals_list,
    format_help,
    format_task_status,
    format_tasks_list,
    parse_approval_callback,
    parse_bridge_command,
)
from deadfall.chatbridge.telegram import TelegramBotClient, approval_keyboard, safe_telegram_error

log = logging.getLogger("deadfall.chatbridge")

_bridge: ChatBridgeService | None = None


def get_bridge() -> ChatBridgeService | None:
    return _bridge


def set_bridge(service: ChatBridgeService | None) -> None:
    global _bridge
    _bridge = service


class ChatBridgeService:
    def __init__(self) -> None:
        self._task: asyncio.Task | None = None
        self._stop = asyncio.Event()
        self._wake = asyncio.Event()

    @property
    def running(self) -> bool:
        return self._task is not None and not self._task.done()

    async def start(self) -> None:
        if self.running:
            return
        self._stop.clear()
        self._task = asyncio.create_task(self._loop(), name="deadfall-chat-bridge")

    async def stop(self) -> None:
        self._stop.set()
        self._wake.set()
        if self._task and not self._task.done():
            self._task.cancel()
            await asyncio.gather(self._task, return_exceptions=True)
        self._task = None

    def reload(self) -> None:
        self._wake.set()

    async def _load_config(self) -> dict[str, Any] | None:
        from deadfall.db.connection import pool
        from deadfall.db.records import decoded

        row = await pool().fetchrow("SELECT * FROM chat_bridge_configs WHERE kind = 'telegram'")
        return decoded(row) if row else None

    async def _record_message(
        self,
        *,
        external_user_id: str,
        external_chat_id: str,
        direction: str,
        command: str,
        body: str,
        meta: dict[str, Any] | None = None,
    ) -> None:
        from deadfall.db.connection import pool

        await pool().execute(
            "INSERT INTO chat_bridge_messages(kind, external_user_id, external_chat_id, direction, command, body, meta) "
            "VALUES('telegram', $1, $2, $3, $4, $5, $6::jsonb)",
            str(external_user_id),
            str(external_chat_id),
            direction,
            command[:64],
            str(body)[:4000],
            json.dumps(meta or {}),
        )

    async def _loop(self) -> None:
        from deadfall.db.connection import pool

        while not self._stop.is_set():
            self._wake.clear()
            try:
                cfg = await self._load_config()
            except Exception as exc:
                log.debug("chat bridge config read failed: %s", exc)
                await self._wait(5.0)
                continue

            if not cfg or not cfg.get("enabled") or not (cfg.get("bot_token") or "").strip():
                await self._wait(10.0)
                continue

            token = cfg["bot_token"].strip()
            base_url = (cfg.get("base_url") or "https://api.telegram.org").strip()
            interval = max(1, min(int(cfg.get("poll_interval_seconds") or 2), 60))
            offset = int(cfg.get("last_update_id") or 0) + 1 if int(cfg.get("last_update_id") or 0) > 0 else 0

            try:
                client = TelegramBotClient(token, base_url=base_url)
                updates = await client.get_updates(offset=offset, timeout=15)
                max_uid = int(cfg.get("last_update_id") or 0)
                for upd in updates:
                    uid = int(upd.get("update_id") or 0)
                    if uid > max_uid:
                        max_uid = uid
                    try:
                        await self._handle_update(client, cfg, upd)
                    except Exception:
                        log.exception("chat bridge failed handling update %s", uid)
                await pool().execute(
                    "UPDATE chat_bridge_configs SET last_update_id = GREATEST(last_update_id, $1), "
                    "last_poll_at = now(), last_error = '', updated_at = now() WHERE kind = 'telegram'",
                    max_uid,
                )
            except asyncio.CancelledError:
                raise
            except Exception as exc:
                err = safe_telegram_error(exc, token)
                log.warning("chat bridge poll error: %s", err)
                try:
                    await pool().execute(
                        "UPDATE chat_bridge_configs SET last_error = $1, last_poll_at = now(), updated_at = now() "
                        "WHERE kind = 'telegram'",
                        err,
                    )
                except Exception:
                    pass
                await self._wait(max(5.0, float(interval)))
                continue

            await self._wait(float(interval))

    async def _wait(self, seconds: float) -> None:
        try:
            await asyncio.wait_for(self._wake.wait(), timeout=seconds)
        except asyncio.TimeoutError:
            pass

    async def _upsert_user(
        self, *, user_id: str, chat_id: str, username: str, display_name: str
    ) -> dict[str, Any]:
        from deadfall.db.connection import pool
        from deadfall.db.records import decoded

        row = await pool().fetchrow(
            "INSERT INTO chat_bridge_users(kind, external_user_id, external_chat_id, username, display_name, last_seen_at) "
            "VALUES('telegram', $1, $2, $3, $4, now()) "
            "ON CONFLICT(kind, external_user_id) DO UPDATE SET "
            "external_chat_id = CASE WHEN EXCLUDED.external_chat_id <> '' THEN EXCLUDED.external_chat_id ELSE chat_bridge_users.external_chat_id END, "
            "username = CASE WHEN EXCLUDED.username <> '' THEN EXCLUDED.username ELSE chat_bridge_users.username END, "
            "display_name = CASE WHEN EXCLUDED.display_name <> '' THEN EXCLUDED.display_name ELSE chat_bridge_users.display_name END, "
            "last_seen_at = now(), updated_at = now() "
            "RETURNING *",
            user_id,
            chat_id,
            username,
            display_name,
        )
        return decoded(row)

    async def _handle_update(self, client: TelegramBotClient, cfg: dict[str, Any], update: dict[str, Any]) -> None:
        if "callback_query" in update:
            await self._handle_callback(client, cfg, update["callback_query"])
            return
        msg = update.get("message")
        if not isinstance(msg, dict) or not msg.get("text"):
            return
        sender = msg.get("from") or {}
        chat = msg.get("chat") or {}
        ext_uid = str(sender.get("id") or "")
        ext_cid = str(chat.get("id") or "")
        if not ext_uid or not ext_cid:
            return
        username = str(sender.get("username") or "")
        display_name = " ".join(
            part for part in (str(sender.get("first_name") or ""), str(sender.get("last_name") or "")) if part
        ).strip()
        user = await self._upsert_user(user_id=ext_uid, chat_id=ext_cid, username=username, display_name=display_name)
        text = str(msg.get("text") or "").strip()
        cmd, arg = parse_bridge_command(text)

        if user["status"] == "blocked":
            return
        await self._record_message(
            external_user_id=ext_uid, external_chat_id=ext_cid, direction="inbound", command=cmd, body=text
        )
        if user["status"] != "approved":
            reply = (
                f"Access pending admin approval in DEADFALL -> System -> Chat Bridge.\n"
                f"Your Telegram User ID: {ext_uid}"
            )
            await client.send_message(ext_cid, reply)
            await self._record_message(
                external_user_id=ext_uid, external_chat_id=ext_cid, direction="outbound", command="pending", body=reply
            )
            return

        if user["role"] == "viewer" and cmd not in READ_ONLY_COMMANDS:
            reply = "Your role (viewer) only allows read-only commands (/help, /tasks, /status, /approvals)."
            await client.send_message(ext_cid, reply)
            await self._record_message(
                external_user_id=ext_uid, external_chat_id=ext_cid, direction="outbound", command=cmd, body=reply
            )
            return

        reply = await self._execute_command(cfg, user, cmd, arg)
        await client.send_message(ext_cid, reply)
        await self._record_message(
            external_user_id=ext_uid, external_chat_id=ext_cid, direction="outbound", command=cmd, body=reply
        )

    async def _handle_callback(self, client: TelegramBotClient, cfg: dict[str, Any], cb: dict[str, Any]) -> None:
        cb_id = str(cb.get("id") or "")
        sender = cb.get("from") or {}
        msg = cb.get("message") or {}
        chat = msg.get("chat") or {}
        ext_uid = str(sender.get("id") or "")
        ext_cid = str(chat.get("id") or "")
        if not ext_uid:
            return
        username = str(sender.get("username") or "")
        user = await self._upsert_user(user_id=ext_uid, chat_id=ext_cid, username=username, display_name="")
        if user["status"] != "approved" or user["role"] == "viewer" or not cfg.get("allow_approvals", True):
            await client.answer_callback_query(cb_id, "Not authorized to decide approvals.")
            return
        parsed = parse_approval_callback(str(cb.get("data") or ""))
        if not parsed:
            await client.answer_callback_query(cb_id, "Unknown action.")
            return
        decision, pending_id = parsed
        try:
            from deadfall.server.routes_intercept import resolve

            await resolve(
                pending_id,
                decision,
                reason="decided via Telegram bridge",
                actor={"sub": f"telegram:{username or ext_uid}"},
            )
            label = "Approved" if decision == "allowed" else "Denied"
            await client.answer_callback_query(cb_id, f"{label} approval #{pending_id}")
            if ext_cid and msg.get("message_id"):
                await client.edit_message_text(
                    ext_cid, int(msg["message_id"]), f"{label} approval #{pending_id} by @{username or ext_uid}"
                )
        except Exception as exc:
            await client.answer_callback_query(cb_id, f"Failed: {str(exc)[:120]}")

    async def _execute_command(self, cfg: dict[str, Any], user: dict[str, Any], cmd: str, arg: str) -> str:
        from deadfall.db.connection import pool
        from deadfall.db.records import decoded, insert

        if cmd in ("start", "help"):
            return format_help()
        if cmd == "tasks":
            rows = await pool().fetch(
                "SELECT id, name, description, status FROM tasks WHERE deleted_at IS NULL AND archived_at IS NULL "
                "ORDER BY id DESC LIMIT 15"
            )
            return format_tasks_list([decoded(r) for r in rows])
        if cmd == "status":
            if not arg.isdecimal():
                return "Usage: /status <task_id>"
            tid = int(arg)
            row = await pool().fetchrow("SELECT * FROM tasks WHERE id = $1 AND deleted_at IS NULL", tid)
            if not row:
                return f"Task #{tid} not found."
            fcnt = await pool().fetchval("SELECT count(*) FROM findings WHERE task_id = $1", tid) or 0
            return format_task_status(decoded(row), int(fcnt))
        if cmd in ("pause", "resume"):
            if not arg.isdecimal():
                return f"Usage: /{cmd} <task_id>"
            tid = int(arg)
            from deadfall.server.engine import get_engine

            eng = get_engine()
            if cmd == "pause":
                await eng.pause_task(tid)
                return f"Paused task #{tid}."
            await eng.resume_task(tid)
            return f"Resumed task #{tid}."
        if cmd == "approvals":
            rows = await pool().fetch(
                "SELECT id, task_id, tool_name, reason FROM intercept_pending WHERE status = 'pending' ORDER BY id LIMIT 10"
            )
            return format_approvals_list([decoded(r) for r in rows])
        if cmd in ("approve", "deny"):
            if not cfg.get("allow_approvals", True):
                return "Approvals via Chat Bridge are disabled in configuration."
            if not arg.isdecimal():
                return f"Usage: /{cmd} <approval_id>"
            ident = int(arg)
            decision = "allowed" if cmd == "approve" else "denied"
            from deadfall.server.routes_intercept import resolve

            await resolve(
                ident,
                decision,
                reason="decided via Telegram bridge",
                actor={"sub": f"telegram:{user.get('username') or user['external_user_id']}"},
            )
            return f"Approval #{ident} marked as {decision}."
        if cmd == "chat":
            prompt = arg.strip()
            if not prompt:
                return "Usage: /chat <message>"
            conv_id = user.get("conversation_id")
            if not conv_id:
                agent_key = (cfg.get("default_agent_key") or "mainagent").strip() or "mainagent"
                conv = await insert(
                    "conversations",
                    {
                        "agent_key": agent_key,
                        "title": f"Telegram: {user.get('username') or user['external_user_id']}",
                        "llm_profile_id": None,
                        "target_gate": False,
                    },
                )
                conv_id = conv["id"]
                await pool().execute(
                    "UPDATE chat_bridge_users SET conversation_id = $1 WHERE id = $2", conv_id, user["id"]
                )
            from deadfall.server.conversation_runtime import get_runtime

            rt = get_runtime()
            if rt.running(conv_id):
                return "Previous agent reply is still running; please wait a moment."
            run = await rt.start(conv_id, prompt, original_message=prompt)
            if run.task is not None:
                await asyncio.wait_for(run.task, timeout=180.0)
            if run.status == "failed":
                return f"Agent error: {run.error or 'unknown failure'}"
            return run.text.strip() or "(empty response)"
        return "Unknown command. Send /help for available commands."

    async def notify_approval(self, pending_row: dict[str, Any]) -> int:
        from deadfall.db.connection import pool

        cfg = await self._load_config()
        if not cfg or not cfg.get("enabled") or not cfg.get("allow_approvals", True) or not cfg.get("bot_token"):
            return 0
        users = await pool().fetch(
            "SELECT external_chat_id FROM chat_bridge_users "
            "WHERE kind = 'telegram' AND status = 'approved' AND role IN ('admin', 'operator') "
            "AND external_chat_id <> ''"
        )
        if not users:
            return 0
        client = TelegramBotClient(cfg["bot_token"], base_url=cfg.get("base_url") or "https://api.telegram.org")
        pid = int(pending_row["id"])
        text = (
            f"Approval required (#{pid})\n"
            f"Tool: {pending_row.get('tool_name', '')}\n"
            f"Task: {pending_row.get('task_id') or '-'}\n"
            f"Reason: {str(pending_row.get('reason') or '')[:300]}"
        )
        kb = approval_keyboard(pid)
        sent = 0
        for row in users:
            try:
                await client.send_message(row["external_chat_id"], text, reply_markup=kb)
                sent += 1
            except Exception as exc:
                log.warning("failed pushing approval #%d to Telegram: %s", pid, safe_telegram_error(exc, cfg["bot_token"]))
        return sent
