from __future__ import annotations

import logging
import json
from typing import TYPE_CHECKING

import asyncpg

if TYPE_CHECKING:
    from asyncpg import Pool

log = logging.getLogger("deadfall.db")

_pool: Pool | None = None


class JSONText(str):
    """A JSON-typed database value, distinguished from ordinary TEXT."""


async def _init_connection(connection) -> None:
    # Preserve asyncpg's text representation for existing raw-query callers,
    # while giving the record boundary enough type information to decode JSON.
    for typename in ("json", "jsonb"):
        await connection.set_type_codec(
            typename,
            schema="pg_catalog",
            encoder=lambda value: value if isinstance(value, str) else json.dumps(value),
            decoder=JSONText,
            format="text",
        )


async def init_pool(dsn: str, *, min_size: int = 2, max_size: int = 10) -> Pool:
    global _pool
    _pool = await asyncpg.create_pool(dsn, min_size=min_size, max_size=max_size, init=_init_connection)
    log.info("database pool opened (min=%d, max=%d)", min_size, max_size)
    return _pool


async def close_pool() -> None:
    global _pool
    if _pool is not None:
        await _pool.close()
        _pool = None
        log.info("database pool closed")


def pool() -> Pool:
    if _pool is None:
        raise RuntimeError("database pool not initialized; call init_pool() first")
    return _pool
