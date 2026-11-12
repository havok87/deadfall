from __future__ import annotations

import json
from typing import Any

from deadfall.db.connection import pool

AGENT_TRAFFIC_BINDING_DEFAULT = True


async def get_setting(key: str, default: Any = None) -> Any:
    row = await pool().fetchrow("SELECT value FROM settings WHERE key = $1", key)
    if row is None:
        return default
    value = row["value"]
    if isinstance(value, str):
        try:
            return json.loads(value)
        except json.JSONDecodeError:
            return value
    return value


async def set_setting(key: str, value: Any) -> dict:
    row = await pool().fetchrow(
        """INSERT INTO settings (key, value) VALUES ($1, $2)
           ON CONFLICT (key) DO UPDATE SET value = $2, updated_at = now()
           RETURNING *""",
        key,
        value if isinstance(value, str) else json.dumps(value),
    )
    return dict(row)


async def delete_setting(key: str) -> bool:
    result = await pool().execute("DELETE FROM settings WHERE key = $1", key)
    return result == "DELETE 1"


async def list_settings() -> list[dict]:
    rows = await pool().fetch("SELECT * FROM settings ORDER BY key")
    return [dict(r) for r in rows]
