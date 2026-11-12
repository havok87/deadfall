from __future__ import annotations

import asyncio
import logging
from typing import Any, Literal

from fastapi import WebSocket
from pydantic import BaseModel

log = logging.getLogger("deadfall.server.broadcast")

EventKind = Literal["new_finding", "activity", "log_entry"]


class BroadcastEvent(BaseModel):
    kind: EventKind
    payload: dict[str, Any]


class ConnectionManager:
    def __init__(self) -> None:
        self._connections: dict[str, set[WebSocket]] = {}
        self._lock = asyncio.Lock()

    async def connect(self, ws: WebSocket, channel: str = "default") -> None:
        await ws.accept()
        async with self._lock:
            self._connections.setdefault(channel, set()).add(ws)
        log.debug("ws connected channel=%s total=%d", channel, len(self._connections[channel]))

    async def disconnect(self, ws: WebSocket, channel: str = "default") -> None:
        async with self._lock:
            conns = self._connections.get(channel)
            if conns:
                conns.discard(ws)
                if not conns:
                    del self._connections[channel]

    async def broadcast(self, event: BroadcastEvent, channel: str = "default") -> None:
        async with self._lock:
            targets = list(self._connections.get(channel, set()))
        payload = event.model_dump_json()
        dead: list[WebSocket] = []
        for ws in targets:
            try:
                await ws.send_text(payload)
            except Exception:
                dead.append(ws)
        for ws in dead:
            await self.disconnect(ws, channel)

    @property
    def active_count(self) -> int:
        return sum(len(s) for s in self._connections.values())


manager = ConnectionManager()
