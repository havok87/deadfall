"""Credential persistence; API masking belongs at the HTTP boundary."""

from deadfall.db.connection import pool
from deadfall.db.lifecycle import lock_task
from deadfall.db.sanitize import text


def normalize(data, *, source="user"):
    result = {}
    for key in ("domain", "username", "password", "note"):
        value = data.get(key, "")
        if not isinstance(value, str):
            raise ValueError(f"credential {key} must be a string")
        result[key] = text(value).strip()
    if not result["domain"] or not result["username"]:
        raise ValueError("credential domain and username are required")
    if result["password"].startswith("__masked__") or result["password"] == "********":
        raise ValueError("a masked credential cannot be stored")
    result["source"] = "agent" if source == "agent" else "user"
    if result["source"] == "agent" and not result["password"]:
        raise ValueError("agent-recorded credentials need the password that was set")
    return result


async def upsert(task_id, data, *, source="user", keep_blank=False, connection=None):
    if connection is None:
        async with pool().acquire() as conn, conn.transaction():
            return await upsert(task_id, data, source=source, keep_blank=keep_blank, connection=conn)
    await lock_task(connection, task_id)
    normalized = normalize(data, source=source)
    row = await connection.fetchrow(
        """INSERT INTO task_credentials(task_id,domain,username,password,source,note)
        VALUES($1,$2,$3,$4,$5,$6)
        ON CONFLICT(task_id,domain,username) DO UPDATE SET
        password=CASE WHEN $7 AND EXCLUDED.password='' THEN task_credentials.password ELSE EXCLUDED.password END,
        source=EXCLUDED.source,
        note=CASE WHEN EXCLUDED.note='' THEN task_credentials.note ELSE EXCLUDED.note END,
        updated_at=now() RETURNING *""",
        task_id,
        normalized["domain"],
        normalized["username"],
        normalized["password"],
        normalized["source"],
        normalized["note"],
        keep_blank,
    )
    return dict(row)
