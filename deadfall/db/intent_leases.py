"""Renewable ownership; every output transaction checks the same locked token."""

import asyncio
import logging
import uuid
from contextlib import asynccontextmanager
from deadfall.db.connection import pool
from deadfall.db.lifecycle import lock_task, LifecycleConflict

log = logging.getLogger(__name__)
TTL_SECONDS = 90


class LeaseLost(LifecycleConflict):
    pass


async def claim(exploration_id, intent_id, *, ttl=TTL_SECONDS, resume=False, connection=None):
    if connection is None:
        async with pool().acquire() as conn, conn.transaction():
            return await claim(exploration_id, intent_id, ttl=ttl, resume=resume, connection=conn)
    token = uuid.uuid4().hex
    tid = await connection.fetchval("SELECT id FROM tasks WHERE exploration_id=$1", exploration_id)
    if tid:
        await lock_task(connection, tid, shared=True)
    return await connection.fetchrow(
        "UPDATE exploration_nodes SET state='running',blocked_reason=NULL,lease_token=$3,"
        "lease_heartbeat_at=now(),lease_expires_at=now()+$4*interval '1 second' "
        "WHERE id=$1 AND exploration_id=$2 AND kind='intent' AND "
        "(state='open' OR (state='running' AND (lease_expires_at<=now() OR lease_expires_at IS NULL)) "
        "OR ($5 AND state='paused')) RETURNING *",
        intent_id, exploration_id, token, ttl, resume,
    )


async def renew(intent_id, token, *, ttl=TTL_SECONDS):
    return bool(await pool().fetchval(
        "UPDATE exploration_nodes SET lease_heartbeat_at=now(),lease_expires_at=now()+$3*interval '1 second' "
        "WHERE id=$1 AND lease_token=$2 AND state='running' RETURNING id", intent_id, token, ttl))


async def assert_owner(conn, *, allow_paused=False):
    from deadfall.agent.run_context import current

    ctx = current.get()
    if not ctx or not ctx.lease_token or not ctx.intent_id:
        return
    if ctx.task_id:
        await lock_task(conn, ctx.task_id, shared=True)
    row = await conn.fetchrow(
        "SELECT lease_token,state FROM exploration_nodes WHERE id=$1 FOR SHARE", ctx.intent_id)
    allowed = ("running", "paused") if allow_paused else ("running",)
    if not row or row["lease_token"] != ctx.lease_token or row["state"] not in allowed:
        raise LeaseLost("intent ownership was lost")


async def finish(intent_id, token, state, error=None):
    return bool(await pool().fetchval(
        "UPDATE exploration_nodes SET state=$3,blocked_reason=$4,lease_expires_at=NULL "
        "WHERE id=$1 AND lease_token=$2 AND state='running' RETURNING id",
        intent_id, token, state, error))


@asynccontextmanager
async def heartbeat(intent_id, token, *, interval=20, ttl=TTL_SECONDS):
    owner = asyncio.current_task()

    async def run():
        while True:
            await asyncio.sleep(interval)
            try:
                valid = await renew(intent_id, token, ttl=ttl)
            except asyncio.CancelledError:
                raise
            except Exception:
                # A failed query does not prove takeover. The next successful CAS does.
                log.warning("intent %s lease heartbeat will retry", intent_id, exc_info=True)
                continue
            if not valid:
                owner.cancel()
                return

    handle = asyncio.create_task(run(), name=f"intent-lease-{intent_id}")
    try:
        yield
    finally:
        handle.cancel()
        await asyncio.gather(handle, return_exceptions=True)
