"""Small schema-aware primitives for the API's database records.

Table names are internal constants. Column names are checked against PostgreSQL
metadata, values are always bound, and JSON encoding happens at one boundary.
"""

from __future__ import annotations

import json
from datetime import datetime
from typing import Any

from deadfall.db.connection import JSONText, pool
from deadfall.db import sanitize

TABLES = frozenset(
    {
        "llm_records",
        "llm_usage",
        "activity",
        "activity_outbox",
        "agent_prompts",
        "agent_prompt_vars",
        "agent_skill_visibility",
        "agent_triggers",
        "agent_visibility",
        "agents",
        "assessment_receiver_logs",
        "assessment_receivers",
        "asset_intercept_rules",
        "assets",
        "chat_bridge_configs",
        "chat_bridge_messages",
        "chat_bridge_users",
        "companies",
        "company_scope",
        "conversation_activities",
        "conversations",
        "exploration_anchors",
        "exploration_edges",
        "exploration_nodes",
        "explorations",
        "finding_retests",
        "coverage_ledger",
        "coverage_ledger_history",
        "finding_traffic_bindings",
        "findings",
        "identities",
        "intercept_pending",
        "intercept_rules",
        "llm_context",
        "llm_profile_health",
        "llm_profiles",
        "mcp_servers",
        "mcp_tools_cache",
        "notification_channels",
        "notification_deliveries",
        "notification_events",
        "proxy_pool",
        "rsi_lesson_evidence",
        "rsi_lesson_usage",
        "rsi_lessons",
        "server_logs",
        "sessions",
        "settings",
        "side_question_requests",
        "side_question_sessions",
        "skill_usage",
        "task_archives",
        "task_asset_links",
        "task_capabilities",
        "task_categories",
        "task_constraints",
        "task_credentials",
        "task_egress_decisions",
        "task_egress_grants",
        "task_hypotheses",
        "task_intercept_rules",
        "task_llm_profiles",
        "task_relations",
        "task_scope",
        "task_templates",
        "target_pins",
        "tasks",
        "tool_usage",
        "tools",
        "traffic_evidence_snapshots",
        "traffic_hook_versions",
        "traffic_hooks",
        "traffic_rewrite_rules",
        "users",
    }
)
_columns: dict[str, dict[str, dict]] = {}


async def columns(table: str) -> dict[str, dict]:
    if table not in TABLES:
        raise ValueError(f"unsupported table: {table}")
    if table not in _columns:
        rows = await pool().fetch(
            "SELECT column_name,data_type,is_nullable,column_default FROM information_schema.columns "
            "WHERE table_schema='public' AND table_name=$1",
            table,
        )
        _columns[table] = {row["column_name"]: dict(row) for row in rows}
    return _columns[table]


def decoded(row: Any) -> dict | None:
    if row is None:
        return None
    def decode(value):
        if isinstance(value, JSONText):
            return json.loads(value)
        if isinstance(value, list):
            return [decode(item) for item in value]
        return value

    return {name: decode(value) for name, value in dict(row).items()}


async def _fields(table: str, data: dict) -> dict:
    schema = await columns(table)
    unknown = set(data) - schema.keys()
    if unknown:
        raise ValueError(f"unsupported {table} fields: {', '.join(sorted(unknown))}")
    result = {}
    for key, value in data.items():
        info = schema[key]
        if value is None and info["is_nullable"] == "NO":
            raise ValueError(f"{key} must not be null")
        if info["data_type"] in ("json", "jsonb") and value is not None:
            value = sanitize.json_text(value)
        else:
            value = sanitize.value(value)
        if info["data_type"].startswith("timestamp") and isinstance(value, str):
            value = datetime.fromisoformat(value.replace("Z", "+00:00"))
        result[key] = value
    return result


async def insert(table: str, data: dict, *, connection=None) -> dict:
    if connection is None and table in {"activity", "conversation_activities", "exploration_nodes", "findings", "tool_usage", "skill_usage", "llm_usage", "coverage_ledger"}:
        async with pool().acquire() as conn, conn.transaction():
            return await insert(table, data, connection=conn)
    if connection is not None:
        await _write_guard(connection, table, data)
    fields = await _fields(table, data)
    db = connection or pool()
    names = ",".join(f'"{key}"' for key in fields)
    placeholders = ",".join(f"${i}" for i in range(1, len(fields) + 1))
    row = await db.fetchrow(
        f'INSERT INTO "{table}" ({names}) VALUES ({placeholders}) RETURNING *',
        *fields.values(),
    )
    return decoded(row)


async def _write_guard(connection, table, data):
    from deadfall.agent.run_context import current
    from deadfall.db.intent_leases import assert_owner
    from deadfall.db.lifecycle import lock_task

    ctx = current.get()
    owned = {"activity", "conversation_activities", "exploration_nodes", "findings", "tool_usage",
             "skill_usage", "llm_usage", "coverage_ledger", "task_scope", "task_credentials"}
    if table not in owned:
        return
    task_id = data.get("task_id") or (ctx.task_id if ctx else None)
    if not task_id and data.get("exploration_id"):
        task_id = await connection.fetchval("SELECT id FROM tasks WHERE exploration_id=$1", int(data["exploration_id"]))
    if task_id:
        await lock_task(connection, int(task_id), shared=True)
    # A paused worker may flush the transcript of its own run; it cannot emit facts.
    await assert_owner(connection, allow_paused=table in {"activity", "conversation_activities", "llm_usage", "tool_usage", "skill_usage"})


async def get(table: str, key: Any, *, key_column="id", connection=None) -> dict | None:
    schema = await columns(table)
    if key_column not in schema:
        raise ValueError("invalid key column")
    return decoded(
        await (connection or pool()).fetchrow(
            f'SELECT * FROM "{table}" WHERE "{key_column}"=$1',
            key,
        )
    )


async def update(table: str, key: Any, data: dict, *, key_column="id", connection=None) -> dict | None:
    fields = await _fields(table, data)
    schema = await columns(table)
    if key_column not in schema:
        raise ValueError("invalid key column")
    if not fields:
        return await get(table, key, key_column=key_column, connection=connection)
    assignments = [f'"{name}"=${i}' for i, name in enumerate(fields, 2)]
    if "updated_at" in schema and "updated_at" not in fields:
        assignments.append("updated_at=now()")
    return decoded(
        await (connection or pool()).fetchrow(
            f'UPDATE "{table}" SET {",".join(assignments)} WHERE "{key_column}"=$1 RETURNING *',
            key,
            *fields.values(),
        )
    )


async def delete(table: str, key: Any, *, key_column="id", connection=None) -> bool:
    if key_column not in await columns(table):
        raise ValueError("invalid key column")
    status = await (connection or pool()).execute(f'DELETE FROM "{table}" WHERE "{key_column}"=$1', key)
    return status != "DELETE 0"


async def select(table: str, *, filters=None, limit=50, offset=0, order_by=None, connection=None):
    """Read records with bound equality filters and validated ordering columns."""
    fields = await _fields(table, {k: v for k, v in (filters or {}).items() if v is not None})
    schema = await columns(table)
    order = order_by or ("id" if "id" in schema else next(iter(schema)))
    if order not in schema:
        raise ValueError("invalid ordering column")
    where = " AND ".join(f'"{key}"=${i}' for i, key in enumerate(fields, 1)) or "true"
    rows = await (connection or pool()).fetch(
        f'SELECT * FROM "{table}" WHERE {where} ORDER BY "{order}" LIMIT ${len(fields) + 1} OFFSET ${len(fields) + 2}',
        *fields.values(),
        min(10000, max(1, limit)),
        max(0, offset),
    )
    return [decoded(row) for row in rows]


async def composite_get(table, key):
    rows = await select(table, filters=key, limit=1)
    return rows[0] if rows else None


async def composite_delete(table, key):
    fields = await _fields(table, key)
    if not fields:
        raise ValueError("record key is required")
    where = " AND ".join(f'"{name}"=${i}' for i, name in enumerate(fields, 1))
    status = await pool().execute(f'DELETE FROM "{table}" WHERE {where}', *fields.values())
    return status != "DELETE 0"


async def composite_update(table, key, values):
    fields = await _fields(table, key)
    changes = await _fields(table, values)
    if not fields:
        raise ValueError("record key is required")
    if not changes:
        return await composite_get(table, key)
    where = " AND ".join(f'"{name}"=${i}' for i, name in enumerate(fields, 1))
    sets = ",".join(f'"{name}"=${i}' for i, name in enumerate(changes, len(fields) + 1))
    return decoded(
        await pool().fetchrow(
            f'UPDATE "{table}" SET {sets} WHERE {where} RETURNING *', *fields.values(), *changes.values()
        )
    )
