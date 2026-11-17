"""Fence live capture against archive/delete before writing the SQLite store."""
from contextlib import asynccontextmanager

from deadfall.db.connection import pool
from deadfall.db.lifecycle import lock_task


async def record(store, entry):
    if not entry.task_id:
        return await store.record(entry)
    async with pool().acquire() as conn, conn.transaction():
        await lock_task(conn, int(entry.task_id), shared=True)
        return await store.record(entry)


@asynccontextmanager
async def stream_write(task_id):
    if not task_id:
        yield
        return
    async with pool().acquire() as conn, conn.transaction():
        await lock_task(conn, int(task_id), shared=True)
        yield
