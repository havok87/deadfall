from __future__ import annotations

from typing import Any

from deadfall.db.connection import pool


# --- tasks ---


async def get_task(task_id: int) -> dict | None:
    row = await pool().fetchrow("SELECT * FROM tasks WHERE id = $1", task_id)
    return dict(row) if row else None


async def list_tasks(
    *,
    company_id: int | None = None,
    status: str | None = None,
    limit: int = 50,
    offset: int = 0,
) -> list[dict]:
    clauses: list[str] = []
    args: list[Any] = []
    if company_id is not None:
        args.append(company_id)
        clauses.append(f"company_id = ${len(args)}")
    if status is not None:
        args.append(status)
        clauses.append(f"status = ${len(args)}")
    where = "WHERE " + " AND ".join(clauses) if clauses else ""
    args.extend([limit, offset])
    sql = f"SELECT * FROM tasks {where} ORDER BY id DESC LIMIT ${len(args) - 1} OFFSET ${len(args)}"
    rows = await pool().fetch(sql, *args)
    return [dict(r) for r in rows]


async def create_task(
    *,
    name: str = "",
    description: str,
    goal: str,
    exploration_id: int,
    company_id: int | None = None,
    category_id: int | None = None,
    status: str = "created",
    timeout_seconds: int = 0,
    llm_profile_id: int | None = None,
) -> dict:
    row = await pool().fetchrow(
        "INSERT INTO tasks (name, description, goal, exploration_id, company_id, "
        "category_id, status, timeout_seconds, llm_profile_id, created_at, updated_at) "
        "VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, now(), now()) RETURNING *",
        name,
        description,
        goal,
        exploration_id,
        company_id,
        category_id,
        status,
        timeout_seconds,
        llm_profile_id,
    )
    return dict(row)


async def update_task(task_id: int, **fields: Any) -> dict | None:
    allowed = {
        "name",
        "description",
        "goal",
        "status",
        "paused",
        "queued",
        "queue_mode",
        "llm_profile_id",
        "active_llm_profile_id",
        "llm_chain_revision",
        "llm_rotate",
        "company_id",
        "category_id",
        "parent_ref",
        "timeout_seconds",
        "plan_heartbeat_seconds",
        "plan_quiet_mode",
        "coverage_enabled",
    }
    sets: list[str] = []
    args: list[Any] = []
    for k, v in fields.items():
        if k not in allowed:
            continue
        args.append(v)
        sets.append(f"{k} = ${len(args)}")
    if not sets:
        return await get_task(task_id)
    args.append(task_id)
    sets.append("updated_at = now()")
    sql = f"UPDATE tasks SET {', '.join(sets)} WHERE id = ${len(args)} RETURNING *"
    row = await pool().fetchrow(sql, *args)
    return dict(row) if row else None


async def delete_task(task_id: int) -> bool:
    result = await pool().execute("DELETE FROM tasks WHERE id = $1", task_id)
    return result == "DELETE 1"


# --- task_relations ---


async def get_task_relation(task_id: int, source_task_id: int) -> dict | None:
    row = await pool().fetchrow(
        "SELECT * FROM task_relations WHERE task_id = $1 AND source_task_id = $2",
        task_id,
        source_task_id,
    )
    return dict(row) if row else None


async def list_task_relations(
    *,
    task_id: int | None = None,
    source_task_id: int | None = None,
    limit: int = 50,
    offset: int = 0,
) -> list[dict]:
    clauses: list[str] = []
    args: list[Any] = []
    if task_id is not None:
        args.append(task_id)
        clauses.append(f"task_id = ${len(args)}")
    if source_task_id is not None:
        args.append(source_task_id)
        clauses.append(f"source_task_id = ${len(args)}")
    where = "WHERE " + " AND ".join(clauses) if clauses else ""
    args.extend([limit, offset])
    sql = f"SELECT * FROM task_relations {where} ORDER BY task_id LIMIT ${len(args) - 1} OFFSET ${len(args)}"
    rows = await pool().fetch(sql, *args)
    return [dict(r) for r in rows]


async def create_task_relation(
    *,
    task_id: int,
    source_task_id: int,
) -> dict:
    row = await pool().fetchrow(
        "INSERT INTO task_relations (task_id, source_task_id) VALUES ($1, $2) RETURNING *",
        task_id,
        source_task_id,
    )
    return dict(row)


async def delete_task_relation(task_id: int, source_task_id: int) -> bool:
    result = await pool().execute(
        "DELETE FROM task_relations WHERE task_id = $1 AND source_task_id = $2",
        task_id,
        source_task_id,
    )
    return result == "DELETE 1"


# --- task_asset_links ---


async def get_task_asset_link(task_id, asset_id):
    from deadfall.db.records import composite_get

    return await composite_get("task_asset_links", {"task_id": task_id, "asset_id": asset_id})


async def list_task_asset_links(*, limit=50, offset=0, **filters):
    from deadfall.db.records import select

    return await select("task_asset_links", filters=filters, limit=limit, offset=offset)


async def create_task_asset_link(*, task_id, asset_id, source="manual", reason=""):
    from deadfall.db.records import insert

    return await insert(
        "task_asset_links", {"task_id": task_id, "asset_id": asset_id, "source": source, "reason": reason}
    )


async def delete_task_asset_link(task_id, asset_id):
    from deadfall.db.records import composite_delete

    return await composite_delete("task_asset_links", {"task_id": task_id, "asset_id": asset_id})


# --- task_scope ---


async def get_task_scope(scope_id: int) -> dict | None:
    row = await pool().fetchrow("SELECT * FROM task_scope WHERE id = $1", scope_id)
    return dict(row) if row else None


async def list_task_scope(
    *,
    task_id: int | None = None,
    kind: str | None = None,
    limit: int = 50,
    offset: int = 0,
) -> list[dict]:
    clauses: list[str] = []
    args: list[Any] = []
    if task_id is not None:
        args.append(task_id)
        clauses.append(f"task_id = ${len(args)}")
    if kind is not None:
        args.append(kind)
        clauses.append(f"kind = ${len(args)}")
    where = "WHERE " + " AND ".join(clauses) if clauses else ""
    args.extend([limit, offset])
    sql = f"SELECT * FROM task_scope {where} ORDER BY id LIMIT ${len(args) - 1} OFFSET ${len(args)}"
    rows = await pool().fetch(sql, *args)
    return [dict(r) for r in rows]


async def create_task_scope(
    *,
    task_id: int,
    kind: str,
    company_id: int | None = None,
    domain: str = "",
    net: str = "",
    value: str = "",
    source: str = "",
    reason: str = "",
) -> dict:
    row = await pool().fetchrow(
        "INSERT INTO task_scope (task_id, kind, company_id, domain, net, value, source, reason, created_at) "
        "VALUES ($1, $2, $3, $4, $5, $6, $7, $8, now()) RETURNING *",
        task_id,
        kind,
        company_id,
        domain,
        net,
        value,
        source,
        reason,
    )
    return dict(row)


async def update_task_scope(scope_id: int, **fields: Any) -> dict | None:
    allowed = {"kind", "company_id", "domain", "net", "value", "source", "reason"}
    sets: list[str] = []
    args: list[Any] = []
    for k, v in fields.items():
        if k not in allowed:
            continue
        args.append(v)
        sets.append(f"{k} = ${len(args)}")
    if not sets:
        return await get_task_scope(scope_id)
    args.append(scope_id)
    sql = f"UPDATE task_scope SET {', '.join(sets)} WHERE id = ${len(args)} RETURNING *"
    row = await pool().fetchrow(sql, *args)
    return dict(row) if row else None


async def delete_task_scope(scope_id: int) -> bool:
    result = await pool().execute("DELETE FROM task_scope WHERE id = $1", scope_id)
    return result == "DELETE 1"


# --- task_credentials ---


async def get_task_credential(credential_id: int) -> dict | None:
    row = await pool().fetchrow("SELECT * FROM task_credentials WHERE id = $1", credential_id)
    return dict(row) if row else None


async def list_task_credentials(
    *,
    task_id: int | None = None,
    limit: int = 50,
    offset: int = 0,
) -> list[dict]:
    clauses: list[str] = []
    args: list[Any] = []
    if task_id is not None:
        args.append(task_id)
        clauses.append(f"task_id = ${len(args)}")
    where = "WHERE " + " AND ".join(clauses) if clauses else ""
    args.extend([limit, offset])
    sql = f"SELECT * FROM task_credentials {where} ORDER BY id LIMIT ${len(args) - 1} OFFSET ${len(args)}"
    rows = await pool().fetch(sql, *args)
    return [dict(r) for r in rows]


async def create_task_credential(*, task_id, domain="", username="", password="", source="manual", note=""):
    from deadfall.db.records import insert

    return await insert(
        "task_credentials",
        dict(task_id=task_id, domain=domain, username=username, password=password, source=source, note=note),
    )


async def update_task_credential(credential_id, **fields):
    from deadfall.db.records import update

    return await update("task_credentials", credential_id, fields)


async def delete_task_credential(credential_id: int) -> bool:
    result = await pool().execute("DELETE FROM task_credentials WHERE id = $1", credential_id)
    return result == "DELETE 1"


# --- task_categories ---


async def get_task_category(category_id: int) -> dict | None:
    row = await pool().fetchrow("SELECT * FROM task_categories WHERE id = $1", category_id)
    return dict(row) if row else None


async def list_task_categories(
    *,
    limit: int = 50,
    offset: int = 0,
) -> list[dict]:
    rows = await pool().fetch(
        "SELECT * FROM task_categories ORDER BY id LIMIT $1 OFFSET $2",
        limit,
        offset,
    )
    return [dict(r) for r in rows]


async def create_task_category(*, name: str, nkey: str = "") -> dict:
    row = await pool().fetchrow(
        "INSERT INTO task_categories (name, nkey, created_at, updated_at) VALUES ($1, $2, now(), now()) RETURNING *",
        name,
        nkey,
    )
    return dict(row)


async def delete_task_category(category_id: int) -> bool:
    result = await pool().execute("DELETE FROM task_categories WHERE id = $1", category_id)
    return result == "DELETE 1"


# --- task_templates ---


async def get_task_template(template_id: int) -> dict | None:
    row = await pool().fetchrow("SELECT * FROM task_templates WHERE id = $1", template_id)
    return dict(row) if row else None


async def list_task_templates(*, limit: int = 50, offset: int = 0) -> list[dict]:
    rows = await pool().fetch(
        "SELECT * FROM task_templates ORDER BY id LIMIT $1 OFFSET $2",
        limit,
        offset,
    )
    return [dict(r) for r in rows]


async def create_task_template(*, name, description="", goal="", nkey="", **fields):
    from uuid import uuid4
    from deadfall.db.records import insert

    return await insert(
        "task_templates", dict(name=name, nkey=nkey or uuid4().hex, description=description, goal=goal, **fields)
    )


async def update_task_template(template_id, **fields):
    from deadfall.db.records import update

    return await update("task_templates", template_id, fields)


async def delete_task_template(template_id: int) -> bool:
    result = await pool().execute("DELETE FROM task_templates WHERE id = $1", template_id)
    return result == "DELETE 1"


# --- task_archives ---


async def get_task_archive(archive_id: int) -> dict | None:
    row = await pool().fetchrow("SELECT * FROM task_archives WHERE id = $1", archive_id)
    return dict(row) if row else None


async def list_task_archives(
    *,
    task_id: int | None = None,
    limit: int = 50,
    offset: int = 0,
) -> list[dict]:
    clauses: list[str] = []
    args: list[Any] = []
    if task_id is not None:
        args.append(task_id)
        clauses.append(f"task_id = ${len(args)}")
    where = "WHERE " + " AND ".join(clauses) if clauses else ""
    args.extend([limit, offset])
    sql = f"SELECT * FROM task_archives {where} ORDER BY id DESC LIMIT ${len(args) - 1} OFFSET ${len(args)}"
    rows = await pool().fetch(sql, *args)
    return [dict(r) for r in rows]


async def create_task_archive(*, task_id, **fields):
    from deadfall.db.records import insert

    return await insert("task_archives", dict(task_id=task_id, **fields))


async def delete_task_archive(archive_id: int) -> bool:
    result = await pool().execute("DELETE FROM task_archives WHERE id = $1", archive_id)
    return result == "DELETE 1"
