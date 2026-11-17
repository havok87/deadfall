"""Resolve the task boundary used by main-agent and finding retest sessions."""
from __future__ import annotations

import json

from deadfall.db.connection import pool


async def conversation_binding(ident, connection=None):
    db = connection or pool()
    owners = set()
    segments = set()
    retest = await db.fetchval(
        "SELECT f.task_id FROM finding_retests r JOIN findings f ON f.id=r.finding_id WHERE r.conversation_id=$1", ident)
    if retest:
        owners.add(retest)
    rows = await db.fetch(
        "SELECT key FROM settings WHERE key ~ '^task\\.chat\\.[0-9]+(\\.[0-9]+)?$' AND value=ANY($1::text[])",
        [str(ident), json.dumps(str(ident))])
    for row in rows:
        parts = row["key"].split(".")
        owners.add(int(parts[2]))
        segments.add(int(parts[3]) if len(parts) > 3 else 0)
    if len(owners) > 1 or len(segments) > 1:
        raise ValueError("conversation has conflicting task owners")
    return next(iter(owners), None), next(iter(segments), None)


async def task_for_conversation(ident, connection=None):
    return (await conversation_binding(ident, connection))[0]
