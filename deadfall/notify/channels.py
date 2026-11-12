from __future__ import annotations

import base64
import hashlib
import hmac
import smtplib
import time
from abc import ABC, abstractmethod
from email.mime.multipart import MIMEMultipart
from email.mime.text import MIMEText
from typing import Any

import httpx
from deadfall.notify.template import render as render_template


class Channel(ABC):
    @abstractmethod
    async def send(self, payload: dict[str, Any]) -> None: ...


class WebhookChannel(Channel):
    def __init__(
        self,
        url: str,
        headers: dict[str, str] | None = None,
        body_template: str | None = None,
        method: str = "POST",
    ) -> None:
        self._url = url
        self._headers = headers or {}
        self._body_template = body_template
        self._method = method.upper()

    async def send(self, payload: dict[str, Any]) -> None:
        if self._body_template:
            body = render_template(self._body_template, payload)
        else:
            body = None
        async with httpx.AsyncClient() as client:
            if body is not None:
                resp = await client.request(
                    self._method,
                    self._url,
                    content=body,
                    headers={**self._headers, "Content-Type": "application/json"},
                    timeout=30,
                )
            else:
                resp = await client.request(
                    self._method, self._url, headers=self._headers, timeout=30,
                    **({"json": payload} if self._method not in ("GET", "HEAD") else {}),
                )
            resp.raise_for_status()


class SlackChannel(Channel):
    def __init__(self, webhook_url: str) -> None:
        self._url = webhook_url

    async def send(self, payload: dict[str, Any]) -> None:
        text = payload.get("text", "")
        if not text:
            name = payload.get("name", "Finding")
            severity = payload.get("severity", "unknown")
            text = f"[{severity.upper()}] {name}"
        blocks = payload.get("blocks")
        body: dict[str, Any] = {"text": text}
        if blocks:
            body["blocks"] = blocks
        async with httpx.AsyncClient() as client:
            resp = await client.post(self._url, json=body, timeout=30)
            resp.raise_for_status()


class TelegramChannel(Channel):
    def __init__(self, bot_token: str, chat_id: str, base_url: str = "") -> None:
        self._token = bot_token
        self._chat_id = chat_id
        self._base_url = (base_url or "https://api.telegram.org").rstrip("/")

    async def send(self, payload: dict[str, Any]) -> None:
        text = payload.get("text", str(payload))
        url = f"{self._base_url}/bot{self._token}/sendMessage"
        async with httpx.AsyncClient() as client:
            resp = await client.post(
                url,
                json={
                    "chat_id": self._chat_id,
                    "text": text,
                    "parse_mode": "Markdown",
                },
                timeout=30,
            )
            resp.raise_for_status()


class DingTalkChannel(Channel):
    def __init__(self, webhook_url: str, secret: str | None = None) -> None:
        self._url = webhook_url
        self._secret = secret

    def _sign(self) -> tuple[str, str]:
        ts = str(int(time.time() * 1000))
        string_to_sign = f"{ts}\n{self._secret}"
        mac = hmac.new(
            self._secret.encode("utf-8"),
            string_to_sign.encode("utf-8"),
            hashlib.sha256,
        ).digest()
        sign = base64.b64encode(mac).decode("utf-8")
        return ts, sign

    async def send(self, payload: dict[str, Any]) -> None:
        url = self._url
        if self._secret:
            ts, sign = self._sign()
            sep = "&" if "?" in url else "?"
            from urllib.parse import quote

            url = f"{url}{sep}timestamp={ts}&sign={quote(sign, safe='')}"
        text = payload.get("text", str(payload))
        body = {"msgtype": "text", "text": {"content": text}}
        async with httpx.AsyncClient() as client:
            resp = await client.post(url, json=body, timeout=30)
            resp.raise_for_status()
            result = resp.json()
            if result.get("errcode", 0) != 0:
                raise RuntimeError(
                    f"DingTalk rejected notification: {result.get('errcode')} {result.get('errmsg', '')}"
                )


class FeishuChannel(Channel):
    def __init__(self, webhook_url: str, secret: str | None = None) -> None:
        self._url = webhook_url
        self._secret = secret

    def _sign(self) -> tuple[int, str]:
        ts = int(time.time())
        string_to_sign = f"{ts}\n{self._secret}"
        mac = hmac.new(string_to_sign.encode("utf-8"), b"", hashlib.sha256).digest()
        return ts, base64.b64encode(mac).decode("utf-8")

    async def send(self, payload: dict[str, Any]) -> None:
        text = payload.get("text", str(payload))
        body: dict[str, Any] = {"msg_type": "text", "content": {"text": text}}
        if self._secret:
            ts, sign = self._sign()
            body["timestamp"] = str(ts)
            body["sign"] = sign
        async with httpx.AsyncClient() as client:
            resp = await client.post(self._url, json=body, timeout=30)
            resp.raise_for_status()
            result = resp.json()
            if result.get("code", result.get("StatusCode", 0)) != 0:
                raise RuntimeError(
                    f"Feishu rejected notification: {result.get('code', result.get('StatusCode'))} {result.get('msg', result.get('StatusMessage', ''))}"
                )


class WeComChannel(Channel):
    def __init__(self, webhook_url: str) -> None:
        self._url = webhook_url

    async def send(self, payload: dict[str, Any]) -> None:
        text = payload.get("text", str(payload))
        body = {"msgtype": "text", "text": {"content": text}}
        async with httpx.AsyncClient() as client:
            resp = await client.post(self._url, json=body, timeout=30)
            resp.raise_for_status()
            result = resp.json()
            if result.get("errcode", 0) != 0:
                raise RuntimeError(f"WeCom rejected notification: {result.get('errcode')} {result.get('errmsg', '')}")


class EmailChannel(Channel):
    def __init__(
        self,
        host: str,
        port: int,
        username: str,
        password: str,
        from_addr: str,
        to_addrs: list[str],
        *,
        use_tls: bool = True,
    ) -> None:
        self._host = host
        self._port = port
        self._username = username
        self._password = password
        self._from = from_addr
        self._to = to_addrs
        self._use_tls = use_tls

    async def send(self, payload: dict[str, Any]) -> None:
        subject = payload.get("subject", payload.get("name", "DEADFALL Notification"))
        html_body = payload.get("html", "")
        text_body = payload.get("text", str(payload))

        msg = MIMEMultipart("alternative")
        msg["Subject"] = subject
        msg["From"] = self._from
        msg["To"] = ", ".join(self._to)
        msg.attach(MIMEText(text_body, "plain"))
        if html_body:
            msg.attach(MIMEText(html_body, "html"))

        import asyncio

        loop = asyncio.get_running_loop()
        await loop.run_in_executor(None, self._smtp_send, msg)

    def _smtp_send(self, msg: MIMEMultipart) -> None:
        if self._use_tls:
            with smtplib.SMTP(self._host, self._port) as srv:
                srv.starttls()
                if self._username:
                    srv.login(self._username, self._password)
                srv.sendmail(self._from, self._to, msg.as_string())
        else:
            with smtplib.SMTP(self._host, self._port) as srv:
                if self._username:
                    srv.login(self._username, self._password)
                srv.sendmail(self._from, self._to, msg.as_string())


class HTTPChannel(Channel):
    def __init__(
        self,
        url: str,
        method: str = "POST",
        headers: dict[str, str] | None = None,
        body_template: str | None = None,
    ) -> None:
        self._url = url
        self._method = method.upper()
        self._headers = headers or {}
        self._body_template = body_template

    async def send(self, payload: dict[str, Any]) -> None:
        async with httpx.AsyncClient() as client:
            kwargs: dict[str, Any] = {
                "headers": self._headers,
                "timeout": 30,
            }
            if self._body_template:
                kwargs["content"] = render_template(self._body_template, payload)
                kwargs["headers"] = {
                    **self._headers,
                    "Content-Type": "application/json",
                }
            elif self._method not in ("GET", "HEAD"):
                kwargs["json"] = payload
            resp = await client.request(self._method, self._url, **kwargs)
            resp.raise_for_status()
