"""Shared lock order for task lifecycle and evidence mutations.

Call inside a transaction. Every destructive task transition locks the task
before its nodes/findings; ordinary mutations use the same order.
"""


class LifecycleConflict(ValueError):
    pass


async def lock_task(connection, task_id, *, allow_archived=False, allow_deleting=False, shared=False):
    row = await connection.fetchrow(
        "SELECT * FROM tasks WHERE id=$1 FOR " + ("SHARE" if shared else "UPDATE"), task_id
    )
    if not row or row["deleted_at"]:
        raise LifecycleConflict("task not found or deleted")
    if row.get("deleting_at") and not allow_deleting:
        raise LifecycleConflict("task deletion is in progress")
    if not allow_archived:
        state = await connection.fetchval(
            "SELECT state FROM task_archives WHERE task_id=$1 ORDER BY id DESC LIMIT 1", task_id
        )
        if row["archived_at"] or state not in (None, "archive_failed"):
            raise LifecycleConflict("task is archiving or archived; restore it before editing")
    return row


async def lock_finding(connection, finding_id, *, version=None):
    owner = await connection.fetchrow("SELECT task_id FROM findings WHERE id=$1", finding_id)
    if not owner:
        raise LifecycleConflict("finding not found")
    if owner["task_id"]:
        await lock_task(connection, owner["task_id"])
    row = await connection.fetchrow("SELECT * FROM findings WHERE id=$1 FOR UPDATE", finding_id)
    if not row:
        raise LifecycleConflict("finding not found")
    if version is not None and version != row["evidence_version"]:
        raise LifecycleConflict("evidence version changed; reload before editing")
    return row


def evidence_version(value):
    if isinstance(value, bool) or value is None:
        raise ValueError("version must be a nonnegative integer")
    if isinstance(value, str) and value.isdecimal():
        value = int(value)
    if not isinstance(value, int) or value < 0:
        raise ValueError("version must be a nonnegative integer")
    return value
