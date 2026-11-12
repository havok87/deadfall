from __future__ import annotations

import asyncio
import logging
from collections import deque

from deadfall.db.connection import pool

_FLUSH_INTERVAL = 2.0
_FLUSH_SIZE = 50
_buffer: deque[tuple[str, str, str]] = deque()
_task: asyncio.Task | None = None
_handler: logging.Handler | None = None
_previous_level = logging.NOTSET
_wake: asyncio.Event | None = None
_loop: asyncio.AbstractEventLoop | None = None
_closing = False


async def _flush() -> None:
    if not _buffer:
        return
    batch = []
    while _buffer:
        batch.append(_buffer.popleft())
    p = pool()
    await p.executemany(
        "INSERT INTO server_logs (level, tag, text, created_at) VALUES ($1, $2, $3, now())",
        batch,
    )


async def _run_flush_loop() -> None:
    while not _closing:
        try:
            await asyncio.wait_for(_wake.wait(), _FLUSH_INTERVAL)
        except asyncio.TimeoutError:
            pass
        _wake.clear()
        try:
            await _flush()
        except Exception:
            pass


class DBLogHandler(logging.Handler):
    def emit(self, record: logging.LogRecord) -> None:
        level = "error" if record.levelno >= logging.ERROR else "warn" if record.levelno >= logging.WARNING else "info"
        _buffer.append((level, record.name, self.format(record)))
        if len(_buffer) >= _FLUSH_SIZE and _loop and _wake:
            _loop.call_soon_threadsafe(_wake.set)


def install(level: int = logging.INFO) -> None:
    global _task, _handler, _previous_level, _wake, _loop, _closing
    if _handler is not None:
        return
    handler = DBLogHandler()
    handler.setLevel(level)
    logger = logging.getLogger("deadfall")
    _previous_level = logger.level
    logger.setLevel(level)
    logger.addHandler(handler)
    _handler = handler
    try:
        _loop = asyncio.get_running_loop()
        _wake = asyncio.Event()
        _closing = False
        _task = _loop.create_task(_run_flush_loop())
    except RuntimeError:
        pass


async def close() -> None:
    global _task, _handler, _closing, _loop
    if _handler:
        logger = logging.getLogger("deadfall")
        logger.removeHandler(_handler)
        logger.setLevel(_previous_level)
        _handler.close()
        _handler = None
    if _task:
        _closing = True
        _wake.set()
        await asyncio.gather(_task, return_exceptions=True)
        _task = None
        _loop = None
    await _flush()
