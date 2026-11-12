from __future__ import annotations

import re

from deadfall.db.connection import pool


def generate_nkey(name: str) -> str:
    key = name.lower().strip()
    key = re.sub(r"[^a-z0-9]+", "-", key)
    key = key.strip("-")
    key = re.sub(r"-{2,}", "-", key)
    return key


async def ensure_unique_nkey(table: str, nkey: str) -> str:
    _SAFE_TABLE = re.compile(r"^[a-z_][a-z0-9_]*$")
    if not _SAFE_TABLE.match(table):
        raise ValueError(f"invalid table name: {table}")

    db = pool()
    row = await db.fetchrow(f"SELECT 1 FROM {table} WHERE nkey = $1 LIMIT 1", nkey)
    if not row:
        return nkey

    suffix = 2
    while True:
        candidate = f"{nkey}-{suffix}"
        row = await db.fetchrow(f"SELECT 1 FROM {table} WHERE nkey = $1 LIMIT 1", candidate)
        if not row:
            return candidate
        suffix += 1
