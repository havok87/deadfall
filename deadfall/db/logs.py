from deadfall.db.records import insert, decoded
from deadfall.db.connection import pool


async def insert_log(*, level="info", message="", source="", metadata=None):
    return await insert("server_logs", dict(level=level, tag=source, text=message))


async def list_logs(*, level=None, source=None, limit=100, offset=0, **kwargs):
    rows = await pool().fetch(
        "SELECT * FROM server_logs WHERE ($1::text IS NULL OR level=$1) AND ($2::text IS NULL OR tag=$2) ORDER BY id DESC LIMIT $3 OFFSET $4",
        level,
        source,
        limit,
        offset,
    )
    return [decoded(r) for r in rows]


async def delete_logs_before(before):
    return await pool().execute("DELETE FROM server_logs WHERE created_at<$1", before)
