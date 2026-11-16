"""Notification destination policy enforced again at each actual connection."""

from __future__ import annotations

import asyncio
import ipaddress
import os
import socket
from urllib.parse import urlsplit

import httpx


def allow_local_targets():
    return any(
        os.getenv(name, "").strip().lower() in ("1", "true")
        for name in ("DEADFALL_NOTIFY_ALLOW_LOCAL", "ARTEX_NOTIFY_ALLOW_LOCAL")
    )


def _is_blocked_ip(addr: str) -> bool:
    try:
        ip = ipaddress.ip_address(addr)
    except ValueError:
        return True
    ip = getattr(ip, "ipv4_mapped", None) or ip
    return ip.is_loopback or ip.is_link_local or ip.is_unspecified or ip.is_multicast


def validate_url(url):
    try:
        parsed = urlsplit(url)
        parsed.port
    except (TypeError, ValueError) as exc:
        raise ValueError("invalid notification URL") from exc
    if parsed.scheme not in ("http", "https") or not parsed.hostname or parsed.username or parsed.password:
        raise ValueError("notification URL must be HTTP(S), have a host and omit credentials")
    if any(c.isspace() or ord(c) < 32 for c in url):
        raise ValueError("invalid notification URL")
    try:
        literal = ipaddress.ip_address(parsed.hostname)
    except ValueError:
        literal = None
    if literal is not None and not allow_local_targets() and _is_blocked_ip(str(literal)):
        raise ValueError("blocked notification destination")
    return parsed


def resolve_host(host, port):
    addresses = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    ips = list(dict.fromkeys(row[4][0] for row in addresses))
    if not ips or not allow_local_targets() and any(_is_blocked_ip(ip) for ip in ips):
        raise ValueError("blocked notification destination")
    return ips


def is_safe_url(url: str) -> bool:
    try:
        parsed = validate_url(url)
        resolve_host(parsed.hostname, parsed.port or (443 if parsed.scheme == "https" else 80))
        return True
    except (OSError, ValueError):
        return False


class ProtectedTransport(httpx.AsyncBaseTransport):
    """Resolve once and connect to that IP; retain HTTP Host and TLS SNI."""

    def __init__(self, transport=None):
        self.transport = transport or httpx.AsyncHTTPTransport()

    async def handle_async_request(self, request):
        original = request.url
        validate_url(str(original))
        ips = await asyncio.to_thread(resolve_host, original.host, original.port)
        headers = request.headers.copy()
        headers["Host"] = original.netloc.decode("ascii")
        pinned = httpx.Request(
            request.method,
            original.copy_with(host=ips[0]),
            headers=headers,
            stream=request.stream,
            extensions={**request.extensions, "sni_hostname": original.host},
        )
        return await self.transport.handle_async_request(pinned)

    async def aclose(self):
        await self.transport.aclose()


async def _redirect_guard(response):
    if response.is_redirect and "location" in response.headers:
        target = response.request.url.join(response.headers["location"])
        if target.netloc != response.request.url.netloc:
            raise ValueError("notification cross-host redirect refused")


def http_client():
    return httpx.AsyncClient(
        transport=ProtectedTransport(),
        follow_redirects=True,
        max_redirects=5,
        timeout=15,
        trust_env=False,
        event_hooks={"response": [_redirect_guard]},
    )
