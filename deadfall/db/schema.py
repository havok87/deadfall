from __future__ import annotations

import logging
from pathlib import Path

from deadfall.db.connection import pool

log = logging.getLogger("deadfall.db.schema")

_SCHEMA_PATHS = [
    Path(__file__).parent / "schema.sql",
    Path(__file__).parent.parent.parent / "schema.sql",
]


def _find_schema() -> str | None:
    for p in _SCHEMA_PATHS:
        if p.exists():
            return p.read_text()
    return None


async def run_schema(schema_sql: str) -> None:
    async with pool().acquire() as conn:
        await conn.execute(schema_sql)


async def ensure_schema() -> None:
    sql = _find_schema()
    if sql is None:
        log.warning("schema.sql not found; skipping auto-migration")
        return
    from deadfall.db.migrations import apply_migrations, schema_lock, validate_migrations

    async with pool().acquire() as conn:
        async with schema_lock(conn):
            await validate_migrations(conn)
            await conn.execute(sql)
            await apply_migrations(conn)
    from deadfall.db.records import _columns

    _columns.clear()
    log.info("database schema applied")
