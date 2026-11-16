"""Shared task/category/template normalization without route-specific defaults."""

from __future__ import annotations
from deadfall.db.connection import pool


def name(value, maximum):
    if not isinstance(value, str):
        raise ValueError("name must be a string")
    value = " ".join(value.split())
    if not value or len(value) > maximum:
        raise ValueError(f"name must contain 1..{maximum} characters")
    return value


def metadata(body):
    if not body:
        raise ValueError("no fields supplied")
    result = dict(body)
    if "name" in result:
        value = result["name"]
        if not isinstance(value, str) or not value.strip() or len(value.strip()) > 200:
            raise ValueError("name must contain 1..200 characters")
        result["name"] = value.strip()
    if "pinned" in result and not isinstance(result["pinned"], bool):
        raise ValueError("pinned must be a boolean")
    return result


def positive_id(value):
    if isinstance(value, bool) or isinstance(value, float):
        raise ValueError("id must be a positive integer")
    try:
        value = int(value)
    except (TypeError, ValueError):
        raise ValueError("id must be a positive integer") from None
    if value <= 0 or value > 9223372036854775807:
        raise ValueError("id must be a positive integer")
    return value


def company_ids(values):
    if not isinstance(values, list):
        raise ValueError("company_ids must be an array")
    values = list(dict.fromkeys(positive_id(v) for v in values))
    if len(values) > 32:
        raise ValueError("at most 32 companies")
    return values


def source_ids(values):
    if not isinstance(values, list) or len(values) > 8:
        raise ValueError("at most 8 source tasks")
    return list(dict.fromkeys(positive_id(v) for v in values))


def category_id(body):
    if "category_id" not in body:
        raise ValueError("category_id is required")
    if body["category_id"] is None:
        return None
    if type(body["category_id"]) is not int:
        raise ValueError("category_id must be a positive integer or null")
    return positive_id(body["category_id"])


def template(data, *, patch=False):
    data = dict(data)
    if patch and not data:
        raise ValueError("no fields supplied")
    for key in ("name", "description", "goal"):
        if patch and key not in data:
            continue
        value = data.get(key, "")
        if not isinstance(value, str):
            raise ValueError(key + " must be a string")
        value = name(value, 120) if key == "name" else value.strip()
        if not value or len(value) > (120 if key == "name" else 16000):
            raise ValueError(key + " is empty or too long")
        data[key] = value
    if "name" in data:
        data["nkey"] = data["name"].lower()
    if "category_id" in data and data["category_id"] is not None:
        data["category_id"] = positive_id(data["category_id"])
    return data


async def set_categories(task_ids, selected_category):
    if not isinstance(task_ids, list):
        raise ValueError("select 1..100 tasks")
    requested = []
    seen = set()
    for raw in task_ids:
        try:
            ident = positive_id(raw)
            key = str(ident)
        except ValueError:
            ident = None
            key = str(raw).strip()
        identity = (ident is not None, key)
        if identity not in seen:
            requested.append((key, ident))
            seen.add(identity)
    if not 1 <= len(requested) <= 100:
        raise ValueError("select 1..100 tasks")
    ids = [ident for _, ident in requested if ident is not None]
    category = category_id({"category_id": selected_category})
    async with pool().acquire() as conn, conn.transaction():
        if category is not None and not await conn.fetchval(
            "SELECT id FROM task_categories WHERE id=$1 FOR KEY SHARE", category
        ):
            raise ValueError("category not found")
        # Ordered locks avoid deadlocks when overlapping batches arrive together.
        live = await conn.fetch(
            "SELECT id FROM tasks WHERE id=ANY($1::bigint[]) AND deleted_at IS NULL ORDER BY id FOR UPDATE", ids
        )
        found = [r["id"] for r in live]
        await conn.execute("UPDATE tasks SET category_id=$2 WHERE id=ANY($1::bigint[])", found, category)
        return {
            "updated": found,
            "missing": [i for i in ids if i not in found],
            "items": [
                {"id": key, "ok": True}
                if ident in found
                else {"id": key, "ok": False, "error": "bad task id" if ident is None else "task not found"}
                for key, ident in requested
            ],
        }


async def save_named(table, data, *, ident=None):
    """Serialize normalized identity checks, including legacy random nkeys."""
    import asyncpg
    from deadfall.db.records import _fields, decoded

    if table not in ("task_categories", "task_templates"):
        raise ValueError("unsupported named object")
    if table == "task_templates":
        data = template(data, patch=ident is not None)
    else:
        data = {"name": name(data.get("name"), 80)}
        data["nkey"] = data["name"].lower()
    async with pool().acquire() as conn, conn.transaction():
        await conn.execute("SELECT pg_advisory_xact_lock($1)", 7337741004)
        if ident is not None and not await conn.fetchval(f"SELECT id FROM {table} WHERE id=$1 FOR UPDATE", ident):
            return None
        if "name" in data:
            rows = await conn.fetch(f"SELECT id,name FROM {table}")
            if any(row["id"] != ident and " ".join(row["name"].split()).lower() == data["nkey"] for row in rows):
                raise asyncpg.UniqueViolationError("name already exists")
        fields = await _fields(table, data)
        columns, values = list(fields), list(fields.values())
        if ident is None:
            placeholders = ",".join(f"${i}" for i in range(1, len(values) + 1))
            row = await conn.fetchrow(
                f"INSERT INTO {table} ({','.join(columns)}) VALUES ({placeholders}) RETURNING *", *values
            )
        else:
            sets = ",".join(f"{key}=${i}" for i, key in enumerate(columns, 1))
            row = await conn.fetchrow(
                f"UPDATE {table} SET {sets},updated_at=now() WHERE id=${len(values) + 1} RETURNING *",
                *values,
                ident,
            )
        return decoded(row)
