"""Capture provider wire bodies while preserving streaming and concurrent calls."""

from __future__ import annotations

from contextlib import contextmanager
from contextvars import ContextVar
from dataclasses import dataclass, field

import httpx


@dataclass
class WireCapture:
    request: bytes = b""
    attempts: list[tuple[int, bytearray]] = field(default_factory=list)

    @property
    def raw_request(self):
        return self.request.decode("utf-8", errors="replace")

    @property
    def raw_response(self):
        if len(self.attempts) == 1:
            return bytes(self.attempts[0][1]).decode("utf-8", errors="replace")
        return "\n".join(
            f"===== attempt {i + 1}/{len(self.attempts)} — HTTP {status} =====\n"
            + bytes(body).decode("utf-8", errors="replace")
            for i, (status, body) in enumerate(self.attempts)
        )


current_wire: ContextVar[WireCapture | None] = ContextVar("deadfall_wire", default=None)


@contextmanager
def capture_wire(enabled=True):
    capture = WireCapture() if enabled else None
    token = current_wire.set(capture)
    try:
        yield capture
    finally:
        current_wire.reset(token)


class _TeeStream(httpx.AsyncByteStream):
    def __init__(self, stream, target):
        self.stream, self.target = stream, target

    async def __aiter__(self):
        async for chunk in self.stream:
            self.target.extend(chunk)
            yield chunk

    async def aclose(self):
        await self.stream.aclose()


async def _request(request):
    if (capture := current_wire.get()) is not None and not capture.request:
        capture.request = await request.aread()


async def _response(response):
    if (capture := current_wire.get()) is None:
        return
    body = bytearray()
    capture.attempts.append((response.status_code, body))
    if response.is_stream_consumed:
        body.extend(response.content)
    else:
        base = next(
            (base for base in type(response.stream).__mro__ if base.__name__ == "AsyncByteStream"),
            httpx.AsyncByteStream,
        )
        tee = _TeeStream if issubclass(_TeeStream, base) else type("_SDKStreamTee", (_TeeStream, base), {})
        response.stream = tee(response.stream, body)


def instrument(client):
    """Install once, including on injected MockTransport clients used by tests."""
    if _request not in client.event_hooks["request"]:
        client.event_hooks["request"].append(_request)
        client.event_hooks["response"].append(_response)
    return client
