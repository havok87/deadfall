"""Durable ownership journal for task file changes around PostgreSQL commits."""
from __future__ import annotations

import json
import logging
import shutil
import asyncio
import contextvars
import weakref
from contextlib import asynccontextmanager
from pathlib import Path

from deadfall.db.connection import pool
from deadfall.db.records import decoded

log = logging.getLogger(__name__)
_slots = weakref.WeakKeyDictionary()
_in_operation = contextvars.ContextVar("task_file_operation_slot", default=False)
_in_restore = contextvars.ContextVar("task_restore_guard", default=False)


@asynccontextmanager
async def restore_guard():
    """Keep imports and their commit/abort receipts indivisible to other restores."""
    if _in_restore.get():
        yield
        return
    async with pool().acquire() as conn:
        await conn.execute('SELECT pg_advisory_lock(7337741009)')
        token = _in_restore.set(True)
        try:
            yield
        finally:
            _in_restore.reset(token)
            await conn.execute('SELECT pg_advisory_unlock(7337741009)')


@asynccontextmanager
async def operation_slot():
    if _in_operation.get():
        yield
        return
    loop = asyncio.get_running_loop()
    semaphore = _slots.setdefault(loop, asyncio.Semaphore(2))
    async with semaphore:
        token = _in_operation.set(True)
        try:
            yield
        finally:
            _in_operation.reset(token)


@asynccontextmanager
async def task_guard(task_id):
    """Serialize recovery with live operations across server processes."""
    async with operation_slot(), pool().acquire() as conn:
        key = 7_337_800_000_000 + int(task_id)
        await conn.execute('SELECT pg_advisory_lock($1)', key)
        try:
            yield
        finally:
            await conn.execute('SELECT pg_advisory_unlock($1)', key)


def managed(root, relative):
    root = Path(root).resolve()
    relative = Path(relative)
    if relative.is_absolute() or '..' in relative.parts or not relative.parts:
        raise ValueError('invalid managed task path')
    candidate = root / relative
    if not candidate.resolve().is_relative_to(root) or any((root.joinpath(*relative.parts[:i])).is_symlink() for i in range(1, len(relative.parts)+1)):
        raise ValueError('task operation path escapes its data directory')
    return candidate


async def prepare(task_id, kind, manifest, *, connection=None):
    return await (connection or pool()).fetchval(
        'INSERT INTO task_file_operations(task_id,kind,manifest) VALUES($1,$2,$3::jsonb) RETURNING id',
        task_id, kind, json.dumps(manifest))


async def committed(conn, ident):
    await conn.execute("UPDATE task_file_operations SET phase='database_committed',updated_at=now() WHERE id=$1", ident)


async def finish(ident, root, *, commit=True):
    kind = await pool().fetchval('SELECT kind FROM task_file_operations WHERE id=$1', ident)
    if kind == 'restore':
        async with restore_guard():
            return await _finish_locked(ident, root, commit=commit)
    return await _finish_locked(ident, root, commit=commit)


async def _finish_locked(ident, root, *, commit):
    async with pool().acquire() as conn, conn.transaction():
        await conn.execute('SELECT pg_advisory_xact_lock($1)', 7_337_900_000_000 + int(ident))
        return await _finish(ident, root, commit=commit, connection=conn)


async def _finish(ident, root, *, commit, connection):
    row = await connection.fetchrow('SELECT * FROM task_file_operations WHERE id=$1', ident)
    if not row or row['phase'] == 'complete':
        return ''
    # COMMIT can succeed on PostgreSQL even when its acknowledgement is lost.
    # The durable phase, written in that transaction, overrides caller cleanup.
    commit = commit or row['phase'] == 'database_committed'
    data = decoded(row)['manifest']
    try:
        if row['kind'] == 'restore':
            from deadfall.traffic.importer import settle_import
            await settle_import(root, ident, commit=commit)
            if not commit:
                for relative in reversed(data.get('installed', [])):
                    remove(managed(root, relative))
        elif row['kind'] in ('delete', 'archive_remove'):
            if commit and data.get('delete_traffic_task'):
                from deadfall.traffic.store import TrafficStore

                store = TrafficStore(str(root))
                await store.open()
                try:
                    removed, _ = await store.delete_matching(task_id=data['delete_traffic_task'])
                    data.setdefault('result', {})['traffic_deleted'] = data.get('result', {}).get('traffic_deleted', 0) + removed
                    await pool().execute('UPDATE task_file_operations SET manifest=$2::jsonb WHERE id=$1', ident, json.dumps(data))
                finally:
                    await store.close()
            for move in reversed(data.get('moves', [])):
                source, staged = managed(root, move['source']), managed(root, move['staged'])
                if commit:
                    remove(staged)
                elif staged.exists():
                    if source.exists():
                        raise ValueError('cannot restore quarantined files over an existing directory')
                    source.parent.mkdir(parents=True, exist_ok=True)
                    staged.rename(source)
        elif row['kind'] == 'archive_cleanup' and commit:
            if data.get('delete_traffic_task'):
                from deadfall.traffic.store import TrafficStore
                store = TrafficStore(str(root))
                await store.open()
                try:
                    await store.delete_matching(task_id=data['delete_traffic_task'])
                finally:
                    await store.close()
            for relative in data.get('cleanup', []):
                remove(managed(root, relative))
        await connection.execute("UPDATE task_file_operations SET phase='complete',warning='',updated_at=now() WHERE id=$1", ident)
        return ''
    except Exception as exc:
        warning = 'task file cleanup requires retry: ' + str(exc)
        await connection.execute('UPDATE task_file_operations SET warning=$2,updated_at=now() WHERE id=$1', ident, warning)
        log.warning('%s (operation %s)', warning, ident)
        return warning


def remove(path):
    if path.is_dir():
        shutil.rmtree(path)
    else:
        path.unlink(missing_ok=True)


async def recover(root):
    for row in await pool().fetch("SELECT DISTINCT task_id FROM task_file_operations WHERE phase<>'complete' ORDER BY task_id"):
        async with task_guard(row['task_id']):
            await settle_pending(row['task_id'], root, strict=False)


async def settle_pending(task_id, root, *, strict=True):
    """Call under task_guard before reusing any path from a previous generation."""
    warnings = []
    for row in await pool().fetch("SELECT * FROM task_file_operations WHERE task_id=$1 AND phase<>'complete' ORDER BY id", task_id):
        task = await pool().fetchrow('SELECT deleted_at,archived_at FROM tasks WHERE id=$1', task_id)
        commit = row['phase'] == 'database_committed'
        if row['kind'] == 'restore' and task and task['deleted_at'] is None and task['archived_at'] is None:
            commit = True
        data = decoded(row)['manifest']
        if row['kind'] == 'archive_cleanup' and data.get('delete_traffic_task') and task and task['archived_at'] is None:
            # A prior-version restore may already have reused these paths.
            # Retire obsolete cleanup; deleting them would destroy live data.
            await pool().execute("UPDATE task_file_operations SET phase='complete',warning='cleanup superseded by restored task',updated_at=now() WHERE id=$1", row['id'])
            continue
        warning = await finish(row['id'], root, commit=commit)
        if warning:
            warnings.append(warning)
        if row['kind'] == 'delete' and not commit and not warning and task:
            await pool().execute('UPDATE tasks SET deleting_at=NULL WHERE id=$1 AND deleted_at IS NULL', task_id)
    if warnings and strict:
        raise ValueError('; '.join(warnings))
    return warnings
