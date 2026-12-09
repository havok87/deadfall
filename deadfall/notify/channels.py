from __future__ import annotations

import asyncio
import base64
import hashlib
import hmac
import json
import smtplib
import socket
import ssl
import time
from abc import ABC, abstractmethod
from email.mime.multipart import MIMEMultipart
from email.mime.text import MIMEText
from email.utils import parseaddr
from urllib.parse import quote

from deadfall.notify.template import render as render_template
from deadfall.notify.render import pack_payload, one_line
from deadfall.notify.transport import DeliveryError, request
from deadfall.notify.ssrf import resolve_host, validate_url


def validate_config(kind, config):
    if not isinstance(config, dict):
        raise ValueError("channel config must be an object")
    if kind == "email":
        if not str(config.get("host", "")).strip():
            raise ValueError("SMTP host is required")
        port = config.get("port", 465 if config.get("tls", config.get("use_tls", True)) else 25)
        if isinstance(port, bool) or not isinstance(port, int) or not 1 <= port <= 65535:
            raise ValueError("SMTP port must be 1..65535")
        for key in ("tls", "use_tls"):
            if key in config and not isinstance(config[key], bool):
                raise ValueError("SMTP TLS must be boolean")
        recipients = config.get("to", config.get("to_addrs", []))
        if isinstance(recipients, str):
            recipients = [v.strip() for v in recipients.split(",") if v.strip()]
        sender = config.get("from", config.get("from_addr", ""))
        if not isinstance(recipients, list) or not recipients:
            raise ValueError("SMTP recipients are required")
        for address in [sender, *recipients]:
            if not isinstance(address, str) or any(c in address for c in "\r\n") or "@" not in parseaddr(address)[1]:
                raise ValueError("invalid SMTP address")
        return
    if kind == "telegram":
        if not str(config.get("bot_token", "")).strip() or not str(config.get("chat_id", "")).strip():
            raise ValueError("Telegram token and chat ID are required")
        thread_id = config.get("message_thread_id")
        if thread_id is not None and thread_id != "":
            if isinstance(thread_id, bool) or not isinstance(thread_id, int) or thread_id <= 0:
                raise ValueError("Telegram message_thread_id must be a positive integer")
        validate_url(config.get("base_url") or "https://api.telegram.org")
    elif kind in ("dingtalk", "feishu", "wecom", "slack"):
        validate_url(config.get("webhook") or config.get("webhook_url", ""))
    elif kind in ("webhook", "http"):
        validate_url(config.get("url", ""))
        if str(config.get("method", "POST")).upper() not in ("GET", "POST", "PUT", "PATCH"):
            raise ValueError("unsupported webhook method")
        headers = config.get("headers", {})
        if not isinstance(headers, dict) or any(
            not isinstance(k, str) or not isinstance(v, str) or not k.strip() or any(c in k + v for c in "\r\n")
            for k, v in headers.items()
        ):
            raise ValueError("invalid webhook headers")
        if config.get("body_template") is not None and not isinstance(config["body_template"], str):
            raise ValueError("body template must be text")
    else:
        raise ValueError("unknown channel kind")


def prepared(kind, payload):
    limits = payload.get("_render_limits", {})
    return pack_payload(kind, payload, limits.get("summary", 120), limits.get("assets", 3))


class Channel(ABC):
    @abstractmethod
    async def send(self, payload) -> int: ...


class WebhookChannel(Channel):
    def __init__(self, url, headers=None, body_template=None, method="POST", content_type="application/json"):
        self._url, self._headers, self._body_template, self._method = url, headers or {}, body_template, method.upper()
        self._content_type = content_type

    async def send(self, payload):
        data, kept = prepared("webhook", payload)
        clean = {k: v for k, v in data.items() if not k.startswith("_")}
        headers = dict(self._headers)
        kwargs = {}
        if self._method != "GET":
            if self._body_template:
                body = render_template(self._body_template, clean)
                if "json" in self._content_type:
                    json.loads(body)
                kwargs["content"] = body
            else:
                kwargs["json"] = clean
            headers["Content-Type"] = self._content_type
        await request(self._method, self._url, headers=headers, **kwargs)
        return kept


class HTTPChannel(WebhookChannel):
    pass


def _slack_blocks(text: str) -> list[dict]:
    """Split rendered Slack mrkdwn text into valid Block Kit section blocks (<=3000 chars each, <=50 blocks)."""
    chunks: list[str] = []
    for part in text.split("\n\n"):
        piece = part.strip()
        while len(piece) > 2900:
            chunks.append(piece[:2900])
            piece = piece[2900:]
        if piece:
            chunks.append(piece)
    if not chunks or len(chunks) > 50:
        return []
    blocks: list[dict] = []
    include_dividers = len(chunks) > 1 and (len(chunks) * 2 - 1) <= 50
    for idx, chunk in enumerate(chunks):
        if idx > 0 and include_dividers:
            blocks.append({"type": "divider"})
        blocks.append({"type": "section", "text": {"type": "mrkdwn", "text": chunk}})
    return blocks


class SlackChannel(Channel):
    def __init__(self, webhook_url):
        self._url = webhook_url

    async def send(self, payload):
        data, kept = prepared("slack", payload)
        body: dict = {"text": data["text"]}
        if payload.get("blocks"):
            body["blocks"] = payload["blocks"]
        else:
            blocks = _slack_blocks(data["text"])
            if blocks:
                body["blocks"] = blocks
        await request("POST", self._url, json=body)
        return kept


class TelegramChannel(Channel):
    def __init__(self, bot_token, chat_id, base_url="", message_thread_id=None):
        self._token, self._chat_id = bot_token, chat_id
        self._base_url = (base_url or "https://api.telegram.org").rstrip("/")
        self._thread = (
            int(message_thread_id)
            if isinstance(message_thread_id, int) and not isinstance(message_thread_id, bool) and message_thread_id > 0
            else None
        )

    async def send(self, payload):
        data, kept = prepared("telegram", payload)
        body = {"chat_id": self._chat_id, "text": data["text"], "parse_mode": "HTML", "disable_web_page_preview": False}
        if self._thread is not None:
            body["message_thread_id"] = self._thread
        response = await request("POST", f"{self._base_url}/bot{self._token}/sendMessage", json=body)
        result = response.json()
        if result.get("ok") is not True:
            code = result.get("error_code", 0)
            raise DeliveryError(
                f"Telegram {code}: {result.get('description', 'invalid business response')}",
                permanent=code != 429,
                retry_after=(result.get("parameters") or {}).get("retry_after", 0),
            )
        return kept


class DingTalkChannel(Channel):
    def __init__(self, webhook_url, secret=None):
        self._url, self._secret = webhook_url, secret

    def _sign(self):
        ts = str(int(time.time() * 1000))
        mac = hmac.new(self._secret.encode(), f"{ts}\n{self._secret}".encode(), hashlib.sha256).digest()
        return ts, base64.b64encode(mac).decode()

    async def send(self, payload):
        url = self._url
        if self._secret:
            ts, sign = self._sign()
            url += ("&" if "?" in url else "?") + f"timestamp={ts}&sign={quote(sign, safe='')}"
        data, kept = prepared("dingtalk", payload)
        title = one_line(payload.get("name") or "DEADFALL findings", 120)
        link = payload.get("url") or payload.get("detail_url")
        if link and not data["batch"]:
            body = {
                "msgtype": "actionCard",
                "actionCard": {
                    "title": title,
                    "text": data["text"],
                    "btnOrientation": "0",
                    "singleTitle": "View details",
                    "singleURL": link,
                },
            }
        else:
            body = {"msgtype": "markdown", "markdown": {"title": title, "text": data["text"]}}
        result = (await request("POST", url, json=body)).json()
        if result.get("errcode", 0):
            raise DeliveryError(
                f"DingTalk {result['errcode']}: {result.get('errmsg', '')}",
                permanent=result["errcode"] not in (130101, 90018),
            )
        return kept


class FeishuChannel(Channel):
    def __init__(self, webhook_url, secret=None):
        self._url, self._secret = webhook_url, secret

    def _sign(self):
        ts = int(time.time())
        mac = hmac.new(f"{ts}\n{self._secret}".encode(), b"", hashlib.sha256).digest()
        return ts, base64.b64encode(mac).decode()

    async def send(self, payload):
        data, kept = prepared("feishu", payload)
        card = {
            "config": {"wide_screen_mode": True},
            "header": {
                "title": {"tag": "plain_text", "content": one_line(payload.get("name") or "DEADFALL findings", 120)},
                "template": {"critical": "red", "high": "orange", "medium": "yellow", "low": "blue"}.get(
                    payload.get("severity"), "grey"
                ),
            },
            "elements": [{"tag": "div", "text": {"tag": "lark_md", "content": data["text"]}}],
        }
        link = payload.get("url") or payload.get("detail_url")
        if link and not data["batch"]:
            card["elements"].append(
                {
                    "tag": "action",
                    "actions": [
                        {
                            "tag": "button",
                            "text": {"tag": "plain_text", "content": "View details"},
                            "url": link,
                            "type": "primary",
                        }
                    ],
                }
            )
        body = {"msg_type": "interactive", "card": card}
        # Count JSON escaping and card wrappers, which can exceed the raw text length.
        while len(json.dumps(body, ensure_ascii=False).encode()) + 113 > 16000:
            if kept > 1:
                kept -= 1
                candidate = {**payload, "findings": data["items"][:kept]}
                candidate.pop("_packed_kind", None)
                data, _ = prepared("feishu", candidate)
                card["elements"][0]["text"]["content"] = data["text"]
            else:
                content = card["elements"][0]["text"]["content"]
                card["elements"][0]["text"]["content"] = content[: max(0, len(content) - 256)] + "…"
                if len(content) <= 256:
                    card["elements"] = card["elements"][:1]
        if self._secret:
            ts, sign = self._sign()
            body.update(timestamp=str(ts), sign=sign)
        result = (await request("POST", self._url, json=body)).json()
        code = result.get("code", result.get("StatusCode", 0))
        if code:
            raise DeliveryError(
                f"Feishu {code}: {result.get('msg', result.get('StatusMessage', ''))}",
                permanent=code not in (11232, 11233, 230020),
            )
        return kept


class WeComChannel(Channel):
    def __init__(self, webhook_url):
        self._url = webhook_url

    async def send(self, payload):
        data, kept = prepared("wecom", payload)
        result = (
            await request("POST", self._url, json={"msgtype": "markdown", "markdown": {"content": data["text"]}})
        ).json()
        if result.get("errcode", 0):
            raise DeliveryError(
                f"WeCom {result['errcode']}: {result.get('errmsg', '')}", permanent=result["errcode"] != 45009
            )
        return kept


class _PinnedSMTP(smtplib.SMTP):
    def _get_socket(self, host, port, timeout):
        sock = socket.create_connection((resolve_host(host, port)[0], port), timeout=10)
        sock.settimeout(45)
        return sock


class _PinnedSMTPSSL(smtplib.SMTP_SSL):
    def _get_socket(self, host, port, timeout):
        sock = socket.create_connection((resolve_host(host, port)[0], port), timeout=10)
        sock.settimeout(45)
        return self.context.wrap_socket(sock, server_hostname=host)


class EmailChannel(Channel):
    def __init__(self, host, port, username, password, from_addr, to_addrs, *, use_tls=True):
        self._host, self._port, self._username, self._password = host, port, username, password
        self._from, self._to, self._use_tls = from_addr, to_addrs, use_tls
        if isinstance(self._to, str):
            self._to = [v.strip() for v in self._to.split(",") if v.strip()]

    async def send(self, payload):
        data, kept = prepared("email", payload)
        msg = MIMEMultipart("alternative")
        msg["Subject"] = data.get("subject", data.get("name", "DEADFALL Notification"))
        msg["From"], msg["To"] = self._from, ", ".join(self._to)
        msg.attach(MIMEText(data["text"], "plain", "utf-8"))
        if data.get("html"):
            msg.attach(MIMEText(data["html"], "html", "utf-8"))
        await asyncio.to_thread(self._smtp_send, msg)
        return kept

    def _smtp_send(self, msg):
        context = ssl.create_default_context()
        context.minimum_version = ssl.TLSVersion.TLSv1_2
        cls = _PinnedSMTPSSL if self._use_tls else _PinnedSMTP
        kwargs = {"context": context} if self._use_tls else {}
        try:
            with cls(self._host, self._port, timeout=45, **kwargs) as srv:
                secure = self._use_tls
                if not secure:
                    srv.ehlo()
                    if srv.has_extn("starttls"):
                        srv.starttls(context=context)
                        srv.ehlo()
                        secure = True
                if self._username:
                    if not secure:
                        raise DeliveryError("SMTP authentication requires TLS", permanent=True)
                    srv.login(self._username, self._password)
                srv.sendmail(self._from, self._to, msg.as_string())
        except smtplib.SMTPResponseException as exc:
            raise DeliveryError(f"SMTP {exc.smtp_code}", permanent=exc.smtp_code >= 500) from exc
