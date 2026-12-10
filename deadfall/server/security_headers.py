"""Console security headers, strict CSP, build identity, and ETag caching middleware (PARITY-037)."""

from __future__ import annotations

import hashlib
import os
import platform
from typing import Any


def build_identity() -> dict[str, str]:
    from deadfall import __version__

    return {
        "version": __version__,
        "git_sha": os.getenv("DEADFALL_GIT_SHA", "").strip(),
        "build_time": os.getenv("DEADFALL_BUILD_TIME", "").strip(),
        "python_version": platform.python_version(),
    }


def build_csp_header(*, allow_frame_origins: str = "") -> str:
    """Strict Content-Security-Policy blocking external Markdown images (img-src 'self' data: blob:)."""
    frame_src = "'self'"
    extra = (allow_frame_origins or os.getenv("DEADFALL_CSP_FRAME_ORIGINS", "")).strip()
    if extra:
        frame_src = f"'self' {extra}"
    directives = [
        "default-src 'self'",
        "img-src 'self' data: blob:",
        "script-src 'self' 'unsafe-inline'",
        "style-src 'self' 'unsafe-inline'",
        "font-src 'self' data:",
        "connect-src 'self' ws: wss:",
        f"frame-src {frame_src}",
        "frame-ancestors 'none'",
        "base-uri 'self'",
        "form-action 'self'",
    ]
    return "; ".join(directives)


def weak_etag(body: bytes) -> str:
    return f'W/"{hashlib.sha256(body).hexdigest()[:16]}"'


class SecurityHeadersMiddleware:
    """Pure ASGI middleware adding security headers, strict CSP, and static-asset ETag/304."""

    def __init__(self, app: Any, *, allow_frame_origins: str = "") -> None:
        self.app = app
        self._csp = build_csp_header(allow_frame_origins=allow_frame_origins)

    async def __call__(self, scope: dict[str, Any], receive: Any, send: Any) -> None:
        if scope.get("type") != "http":
            await self.app(scope, receive, send)
            return

        path = scope.get("path", "") or ""
        method = (scope.get("method") or "GET").upper()
        is_api = path.startswith("/api/") or path == "/api"
        is_static_get = (not is_api) and method == "GET"

        if not is_static_get:
            async def send_with_headers(message: dict[str, Any]) -> None:
                if message.get("type") == "http.response.start":
                    headers = list(message.get("headers") or [])
                    self._inject_security_headers(headers, include_csp=not is_api)
                    message = {**message, "headers": headers}
                await send(message)

            await self.app(scope, receive, send_with_headers)
            return

        # Buffer small static GET responses to compute ETag and honor If-None-Match (304).
        if_none_match = ""
        for k, v in scope.get("headers") or []:
            if k.lower() == b"if-none-match":
                if_none_match = v.decode("latin-1", errors="ignore").strip()
                break

        start_msg: dict[str, Any] | None = None
        chunks: list[bytes] = []
        buffered = True
        total_len = 0
        max_etag_bytes = 2 * 1024 * 1024

        async def capture(message: dict[str, Any]) -> None:
            nonlocal start_msg, buffered, total_len
            mtype = message.get("type")
            if mtype == "http.response.start":
                headers = list(message.get("headers") or [])
                self._inject_security_headers(headers, include_csp=True)
                start_msg = {**message, "headers": headers}
                if int(message.get("status") or 200) != 200:
                    buffered = False
                    await send(start_msg)
                return
            if mtype == "http.response.body":
                if not buffered:
                    await send(message)
                    return
                body = message.get("body") or b""
                total_len += len(body)
                if total_len > max_etag_bytes:
                    buffered = False
                    assert start_msg is not None
                    await send(start_msg)
                    for prev in chunks:
                        await send({"type": "http.response.body", "body": prev, "more_body": True})
                    chunks.clear()
                    await send(message)
                    return
                chunks.append(body)
                if not message.get("more_body", False):
                    full = b"".join(chunks)
                    assert start_msg is not None
                    headers = list(start_msg["headers"])
                    existing_names = {k.lower() for k, _ in headers}
                    tag = weak_etag(full)
                    if b"etag" not in existing_names:
                        headers.append((b"etag", tag.encode("ascii")))
                    if b"cache-control" not in existing_names:
                        cc = b"public, max-age=31536000, immutable" if "/_next/static/" in path else b"no-cache"
                        headers.append((b"cache-control", cc))
                    if if_none_match and tag in if_none_match:
                        not_mod_headers = [(k, v) for k, v in headers if k.lower() != b"content-length"]
                        await send({"type": "http.response.start", "status": 304, "headers": not_mod_headers})
                        await send({"type": "http.response.body", "body": b"", "more_body": False})
                    else:
                        await send({**start_msg, "headers": headers})
                        await send({"type": "http.response.body", "body": full, "more_body": False})

        await self.app(scope, receive, capture)

    def _inject_security_headers(self, headers: list[tuple[bytes, bytes]], *, include_csp: bool) -> None:
        existing = {k.lower() for k, _ in headers}
        defaults = [
            (b"x-content-type-options", b"nosniff"),
            (b"x-frame-options", b"DENY"),
            (b"referrer-policy", b"no-referrer"),
            (b"permissions-policy", b"camera=(), microphone=(), geolocation=()"),
        ]
        if include_csp:
            defaults.append((b"content-security-policy", self._csp.encode("latin-1")))
        for name, val in defaults:
            if name not in existing:
                headers.append((name, val))
