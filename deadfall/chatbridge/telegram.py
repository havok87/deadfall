"""Telegram Bot API long-polling & messaging client (PARITY-032)."""

from __future__ import annotations

import re
from typing import Any
from urllib.parse import urlsplit


def safe_telegram_error(exc: Exception | str, token: str = "") -> str:
    text = str(exc) or (type(exc).__name__ if isinstance(exc, Exception) else "error")
    if token:
        text = text.replace(token, "[REDACTED]")
    text = re.sub(r"/bot[^/\s]+/", "/bot[REDACTED]/", text)
    return text[:500]


def approval_keyboard(pending_id: int) -> dict[str, Any]:
    return {
        "inline_keyboard": [
            [
                {"text": f"Approve #{pending_id}", "callback_data": f"approval:allow:{pending_id}"},
                {"text": f"Deny #{pending_id}", "callback_data": f"approval:deny:{pending_id}"},
            ]
        ]
    }


def _split_chunks(text: str, limit: int = 3800) -> list[str]:
    clean = str(text or "")
    if len(clean) <= limit:
        return [clean]
    out: list[str] = []
    while clean:
        if len(clean) <= limit:
            out.append(clean)
            break
        cut = clean.rfind("\n", 0, limit)
        if cut < limit // 2:
            cut = limit
        out.append(clean[:cut])
        clean = clean[cut:].lstrip("\n")
    return out


class TelegramBotClient:
    def __init__(self, bot_token: str, base_url: str = "https://api.telegram.org", timeout: float = 30.0) -> None:
        self.token = str(bot_token or "").strip()
        raw_base = str(base_url or "https://api.telegram.org").strip().rstrip("/")
        parsed = urlsplit(raw_base)
        if parsed.scheme.lower() not in ("http", "https") or not parsed.hostname:
            raise ValueError("base_url must be an http(s) URL")
        self.base_url = raw_base
        self.timeout = float(timeout)

    def _url(self, method: str) -> str:
        return f"{self.base_url}/bot{self.token}/{method}"

    async def _call(self, method: str, payload: dict[str, Any] | None = None, *, timeout: float | None = None) -> Any:
        import httpx

        t = timeout if timeout is not None else self.timeout
        try:
            async with httpx.AsyncClient(timeout=t, trust_env=False) as client:
                if payload is None:
                    resp = await client.get(self._url(method))
                else:
                    resp = await client.post(self._url(method), json=payload)
            data = resp.json()
        except Exception as exc:
            raise RuntimeError(safe_telegram_error(exc, self.token)) from exc
        if not isinstance(data, dict) or not data.get("ok"):
            desc = (data.get("description") if isinstance(data, dict) else "") or f"HTTP {resp.status_code}"
            raise RuntimeError(safe_telegram_error(desc, self.token))
        return data.get("result")

    async def get_me(self) -> dict[str, Any]:
        res = await self._call("getMe", timeout=15.0)
        return res if isinstance(res, dict) else {}

    async def get_updates(self, *, offset: int = 0, timeout: int = 20, limit: int = 50) -> list[dict[str, Any]]:
        payload: dict[str, Any] = {
            "offset": int(offset),
            "timeout": max(0, min(int(timeout), 50)),
            "limit": max(1, min(int(limit), 100)),
            "allowed_updates": ["message", "callback_query"],
        }
        res = await self._call("getUpdates", payload, timeout=float(payload["timeout"]) + 15.0)
        return res if isinstance(res, list) else []

    async def send_message(
        self,
        chat_id: str | int,
        text: str,
        *,
        reply_markup: dict[str, Any] | None = None,
        parse_mode: str | None = None,
    ) -> list[dict[str, Any]]:
        sent: list[dict[str, Any]] = []
        chunks = _split_chunks(text)
        for idx, chunk in enumerate(chunks):
            payload: dict[str, Any] = {"chat_id": str(chat_id), "text": chunk}
            if parse_mode:
                payload["parse_mode"] = parse_mode
            if reply_markup and idx == len(chunks) - 1:
                payload["reply_markup"] = reply_markup
            res = await self._call("sendMessage", payload, timeout=20.0)
            if isinstance(res, dict):
                sent.append(res)
        return sent

    async def answer_callback_query(self, callback_query_id: str, text: str = "") -> None:
        payload: dict[str, Any] = {"callback_query_id": str(callback_query_id)}
        if text:
            payload["text"] = text[:200]
        await self._call("answerCallbackQuery", payload, timeout=15.0)

    async def edit_message_text(self, chat_id: str | int, message_id: int, text: str) -> None:
        await self._call(
            "editMessageText",
            {"chat_id": str(chat_id), "message_id": int(message_id), "text": str(text)[:4000]},
            timeout=15.0,
        )
