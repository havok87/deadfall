"""Per-task egress proxy enforcing operator grants and DNS pinning (PARITY-041)."""

from __future__ import annotations

import asyncio
import base64
import ipaddress
import logging
import secrets
import socket
from collections.abc import Awaitable, Callable
from typing import Any
from urllib.parse import urlsplit

from deadfall.guard.egress_grants import is_target_granted, record_egress_decision

log = logging.getLogger("deadfall.sandbox.egress_proxy")


def is_private_or_loopback_ip(ip_str: str) -> bool:
    try:
        addr = ipaddress.ip_address(ip_str)
    except ValueError:
        return True
    return bool(
        addr.is_loopback
        or addr.is_private
        or addr.is_link_local
        or addr.is_multicast
        or addr.is_unspecified
        or addr.is_reserved
    )


def resolve_and_pin(host: str, port: int) -> list[str]:
    """Resolve hostname to canonical IP strings for DNS-pinned upstream dialing."""
    try:
        ipaddress.ip_address(host)
        return [host]
    except ValueError:
        pass
    infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    ips: list[str] = []
    for _fam, _type, _proto, _canon, sockaddr in infos:
        ip = sockaddr[0]
        if ip not in ips:
            ips.append(ip)
    return ips


class TaskEgressProxy:
    """Lightweight per-task HTTP/CONNECT proxy enforcing operator-owned egress grants + DNS pinning."""

    def __init__(
        self,
        task_id: int,
        *,
        listen_host: str = "127.0.0.1",
        listen_port: int = 0,
        grant_loader: Callable[[int], Awaitable[list[dict[str, Any]]]] | None = None,
        decision_recorder: Callable[..., Awaitable[None]] | None = None,
        auth_token: str | None = None,
    ) -> None:
        self.task_id = int(task_id)
        self.listen_host = listen_host
        self.listen_port = int(listen_port)
        self._grant_loader = grant_loader or self._default_grant_loader
        self._decision_recorder = decision_recorder or record_egress_decision
        self.auth_token = auth_token if auth_token is not None else secrets.token_hex(16)
        self._server: asyncio.AbstractServer | None = None
        self.bound_port: int = 0

    @property
    def proxy_url(self) -> str:
        return f"http://{self.listen_host}:{self.bound_port}"

    async def _default_grant_loader(self, task_id: int) -> list[dict[str, Any]]:
        from deadfall.db.connection import pool
        from deadfall.db.records import decoded

        rows = await pool().fetch(
            "SELECT * FROM task_egress_grants WHERE task_id = $1 AND status = 'approved'",
            task_id,
        )
        return [decoded(r) for r in rows]

    async def start(self) -> int:
        self._server = await asyncio.start_server(self._handle_client, self.listen_host, self.listen_port)
        sock = self._server.sockets[0]
        self.bound_port = int(sock.getsockname()[1])
        return self.bound_port

    async def stop(self) -> None:
        if self._server is not None:
            self._server.close()
            await self._server.wait_closed()
            self._server = None

    async def evaluate_target(self, host: str, port: int) -> tuple[bool, str, str]:
        """Return (allowed, pinned_ip, reason) enforcing grants and private-IP protection."""
        grants = await self._grant_loader(self.task_id)
        try:
            ips = await asyncio.to_thread(resolve_and_pin, host, port)
        except OSError as exc:
            await self._safe_record(host=host, port=port, decision="deny", reason=f"DNS resolution failed: {exc}")
            return False, "", f"DNS resolution failed: {exc}"
        if not ips:
            await self._safe_record(host=host, port=port, decision="deny", reason="no DNS records")
            return False, "", "no DNS records"

        pinned_ip = ips[0]
        grant = is_target_granted(grants, host=host, ip=pinned_ip)
        if grant is None:
            reason = f"host {host} ({pinned_ip}) is not in operator-approved egress allowlist"
            await self._safe_record(host=host, port=port, ip=pinned_ip, decision="deny", reason=reason)
            return False, pinned_ip, reason

        # Even if a domain grant matched, block DNS rebinding to private/loopback IPs unless an explicit IP/CIDR grant covers it.
        if is_private_or_loopback_ip(pinned_ip) and grant.get("kind") not in ("ip", "cidr"):
            ip_grant = is_target_granted(grants, host="", ip=pinned_ip)
            if ip_grant is None:
                reason = f"DNS rebinding blocked: {host} resolved to private/loopback IP {pinned_ip}"
                await self._safe_record(host=host, port=port, ip=pinned_ip, decision="deny", reason=reason)
                return False, pinned_ip, reason

        await self._safe_record(
            host=host, port=port, ip=pinned_ip, decision="allow", reason=f"matched grant #{grant.get('id', '')}"
        )
        return True, pinned_ip, "allowed"

    async def _safe_record(self, **kwargs: Any) -> None:
        try:
            await self._decision_recorder(self.task_id, source="sandbox_proxy", **kwargs)
        except Exception:
            log.debug("failed recording egress decision", exc_info=True)

    async def _handle_client(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            line = await asyncio.wait_for(reader.readline(), timeout=15.0)
            if not line:
                return
            parts = line.decode("latin-1", errors="replace").strip().split()
            if len(parts) < 3:
                writer.write(b"HTTP/1.1 400 Bad Request\r\n\r\n")
                await writer.drain()
                return
            method, target, version = parts[0].upper(), parts[1], parts[2]
            raw_headers: list[bytes] = []
            while True:
                hline = await asyncio.wait_for(reader.readline(), timeout=15.0)
                if not hline or hline in (b"\r\n", b"\n"):
                    break
                raw_headers.append(hline)

            if self.auth_token:
                expected = "Basic " + base64.b64encode(f"deadfall:{self.auth_token}".encode("ascii")).decode("ascii")
                provided = ""
                for h in raw_headers:
                    text = h.decode("latin-1", errors="replace")
                    name, sep, val = text.partition(":")
                    if sep and name.strip().lower() == "proxy-authorization":
                        provided = val.strip()
                        break
                if not secrets.compare_digest(provided, expected):
                    writer.write(
                        b"HTTP/1.1 407 Proxy Authentication Required\r\n"
                        b'Proxy-Authenticate: Basic realm="deadfall-sandbox"\r\n'
                        b"Content-Length: 0\r\nConnection: close\r\n\r\n"
                    )
                    await writer.drain()
                    return

            if method == "CONNECT":
                host, _, port_str = target.rpartition(":")
                port = int(port_str) if port_str.isdecimal() else 443
                host = host.strip("[]")
            else:
                parsed = urlsplit(target)
                host = parsed.hostname or ""
                port = parsed.port or (443 if parsed.scheme == "https" else 80)

            allowed, pinned_ip, reason = await self.evaluate_target(host, port)
            if not allowed:
                body = f"Egress blocked by DEADFALL task proxy: {reason}\n".encode("utf-8")
                writer.write(
                    f"HTTP/1.1 403 Forbidden\r\nContent-Type: text/plain\r\nContent-Length: {len(body)}\r\nConnection: close\r\n\r\n".encode(
                        "ascii"
                    )
                    + body
                )
                await writer.drain()
                return

            up_reader, up_writer = await asyncio.wait_for(asyncio.open_connection(pinned_ip, port), timeout=15.0)
            try:
                if method == "CONNECT":
                    writer.write(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                    await writer.drain()
                else:
                    parsed = urlsplit(target)
                    rel = (parsed.path or "/") + (f"?{parsed.query}" if parsed.query else "")
                    up_writer.write(f"{method} {rel} {version}\r\n".encode("latin-1"))
                    for h in raw_headers:
                        if not h.lower().startswith(b"proxy-"):
                            up_writer.write(h)
                    up_writer.write(b"\r\n")
                    await up_writer.drain()

                async def pipe(src: asyncio.StreamReader, dst: asyncio.StreamWriter) -> None:
                    while True:
                        chunk = await src.read(65536)
                        if not chunk:
                            break
                        dst.write(chunk)
                        await dst.drain()

                await asyncio.gather(pipe(reader, up_writer), pipe(up_reader, writer), return_exceptions=True)
            finally:
                up_writer.close()
                await up_writer.wait_closed()
        except Exception:
            pass
        finally:
            writer.close()
            try:
                await writer.wait_closed()
            except Exception:
                pass
