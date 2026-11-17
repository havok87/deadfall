from __future__ import annotations

import asyncio
import logging
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Callable, Coroutine, Optional


from deadfall.db.connection import pool

log = logging.getLogger("deadfall.server.scheduler")

GC_LOG_RETENTION_DAYS = 30
GC_SNAPSHOT_UNREFERENCED_DAYS = 7


@dataclass
class ScheduledJob:
    name: str
    interval_seconds: float
    callback: Callable[[], Coroutine[None, None, None]]
    last_run: Optional[datetime] = None
    handle: Optional[asyncio.Task[None]] = field(default=None, repr=False)


class Scheduler:
    def __init__(self) -> None:
        self._jobs: dict[str, ScheduledJob] = {}
        self._running = False
        self._loop_handle: Optional[asyncio.Task[None]] = None
        self._trigger_queues: dict[str, list[dict]] = {}
        self._trigger_active: dict[str, set[asyncio.Task]] = {}
        self._trigger_config: dict[str, dict] = {}
        self._closing = False
        self._durable_token = __import__("uuid").uuid4().hex
        self._durable_ids = set()

    def register(
        self,
        name: str,
        interval_seconds: float,
        callback: Callable[[], Coroutine[None, None, None]],
    ) -> None:
        self._jobs[name] = ScheduledJob(
            name=name,
            interval_seconds=interval_seconds,
            callback=callback,
        )

    async def start(self) -> None:
        self._closing = False
        self._running = True
        self._register_defaults()
        self._loop_handle = asyncio.create_task(self._tick_loop())
        log.info("scheduler started with %d jobs", len(self._jobs))

    async def stop(self) -> None:
        self._running = False
        self._closing = True
        handles = []
        if self._loop_handle:
            self._loop_handle.cancel()
            handles.append(self._loop_handle)
        for job in self._jobs.values():
            if job.handle and not job.handle.done():
                job.handle.cancel()
                handles.append(job.handle)
        for active in self._trigger_active.values():
            for handle in active:
                handle.cancel()
                handles.append(handle)
        if handles:
            await asyncio.gather(*handles, return_exceptions=True)
        if self._durable_ids:
            await pool().execute("UPDATE agent_trigger_fires SET state='pending',lease_expires_at=NULL WHERE id=ANY($1::bigint[]) AND lease_token=$2",
                                 list(self._durable_ids), self._durable_token)
            self._durable_ids.clear()
        self._trigger_queues.clear()
        self._trigger_active.clear()
        self._trigger_config.clear()
        log.info("scheduler stopped")

    def _register_defaults(self) -> None:
        if "check_triggers" not in self._jobs:
            self.register("check_triggers", 60, self._check_agent_triggers)
        if "gc_logs" not in self._jobs:
            self.register("gc_logs", 3600, self._gc_old_logs)
        if "gc_snapshots" not in self._jobs:
            self.register("gc_snapshots", 3600, self._gc_unreferenced_snapshots)

    async def _tick_loop(self) -> None:
        while self._running:
            now = datetime.now(timezone.utc)
            for job in self._jobs.values():
                due = job.last_run is None or (now - job.last_run).total_seconds() >= job.interval_seconds
                already_running = job.handle is not None and not job.handle.done()
                if due and not already_running:
                    job.last_run = now
                    job.handle = asyncio.create_task(self._safe_run(job))
            await asyncio.sleep(5)

    async def _safe_run(self, job: ScheduledJob) -> None:
        try:
            await job.callback()
        except Exception:
            log.exception("scheduled job %s failed", job.name)

    async def _check_agent_triggers(self):
        from deadfall.db.agent_events import collect

        await collect()
        async with pool().acquire() as conn, conn.transaction():
            await conn.execute(
                "UPDATE agent_trigger_fires SET lease_expires_at=now()+interval '120 seconds' "
                "WHERE id=ANY($1::bigint[]) AND lease_token=$2 AND state='running'",
                list(self._durable_ids), self._durable_token)
            rows = await conn.fetch(
                "SELECT f.* FROM agent_trigger_fires f JOIN agents a ON a.key=f.agent_key AND a.enabled "
                "WHERE f.state='pending' OR (f.state='running' AND f.lease_expires_at<=now()) "
                "ORDER BY f.id FOR UPDATE OF f SKIP LOCKED LIMIT 256")
            for row in rows:
                await conn.execute(
                    "UPDATE agent_trigger_fires SET state='running',lease_token=$2,lease_expires_at=now()+interval '120 seconds' WHERE id=$1",
                    row['id'], self._durable_token)
        for row in rows:
            self._durable_ids.add(row['id'])
            await self.enqueue_trigger(row['agent_key'], row['title'], row['message'], task_id=row['task_id'] or 0,
                                       mergeable=row['mergeable'], durable_id=row['id'])

    async def enqueue_trigger(self, agent_key, title, message, *, task_id=0, mergeable=False, durable_id=None):
        """Queue a fire under the agent's serial/merge/parallel policy."""
        from deadfall.db.records import get

        if self._closing:
            return
        agent = await get("agents", agent_key, key_column="key")
        if not agent or not agent["enabled"]:
            return
        self._trigger_config[agent_key] = {
            "run": "parallel" if agent["trigger_run_mode"] == "parallel" else "serial",
            "merge": agent["trigger_merge_mode"]
            if agent["trigger_merge_mode"] in ("all", "by_task", "none")
            else "all",
            "limit": agent["trigger_max_parallel"],
        }
        task = await get("tasks", task_id) if task_id else None
        if task_id and (not task or task.get("deleted_at") or task.get("deleting_at") or task.get("archived_at")):
            if durable_id:
                await pool().execute("UPDATE agent_trigger_fires SET state='cancelled',lease_expires_at=NULL WHERE id=$1 AND lease_token=$2",
                                     durable_id, self._durable_token)
                self._durable_ids.discard(durable_id)
            return
        self._trigger_queues.setdefault(agent_key, []).append(
            {
                "title": title,
                "message": message[:8000],
                "durable_id": durable_id,
                "task_id": task_id,
                "mergeable": mergeable,
                "context": f"[Task #{task_id} {task['description'][:200]} (goal: {task['goal'][:500]})]"
                if task
                else "",
            }
        )
        self._pump_triggers(agent_key)

    def _pump_triggers(self, agent_key):
        if self._closing:
            return
        cfg = self._trigger_config[agent_key]
        queue = self._trigger_queues.setdefault(agent_key, [])
        active = self._trigger_active.setdefault(agent_key, set())
        limit = 1 if cfg["run"] == "serial" else cfg["limit"] if cfg["limit"] > 0 else float("inf")
        while queue and len(active) < limit:
            head = queue.pop(0)
            group = [head]
            if cfg["run"] == "serial" and cfg["merge"] == "all":
                group.extend(queue[:31])
                del queue[:31]
            elif cfg["run"] == "serial" and cfg["merge"] == "by_task" and head["mergeable"] and head["task_id"]:
                matches = [item for item in queue if item["mergeable"] and item["task_id"] == head["task_id"]][:31]
                group.extend(matches)
                queue[:] = [item for item in queue if item not in matches]
            handle = asyncio.create_task(self._run_trigger(agent_key, group), name=f"trigger-{agent_key}")
            active.add(handle)

    async def _run_trigger(self, agent_key, group):
        from deadfall.db.records import insert
        from deadfall.server.conversation_runtime import get_runtime

        durable_ids = [item["durable_id"] for item in group if item.get("durable_id")]
        settled = False
        try:
            blocks, seen = [], set()
            for item in group:
                if item["context"] and item["task_id"] not in seen:
                    blocks.append(item["context"])
                    seen.add(item["task_id"])
                blocks.append(item["message"])
            existing = await pool().fetchval(
                "SELECT conversation_id FROM agent_trigger_fires WHERE id=ANY($1::bigint[]) AND conversation_id IS NOT NULL ORDER BY id LIMIT 1",
                durable_ids) if durable_ids else None
            gated = any([bool(await pool().fetchval("SELECT target_gate FROM tasks WHERE id=$1", int(item["task_id"])))
                         for item in group if item.get("task_id")])
            conv = {"id": existing} if existing else await insert("conversations", {
                "agent_key": agent_key, "title": group[0]["title"], "target_gate": gated})
            if durable_ids:
                await pool().execute(
                    "UPDATE agent_trigger_fires SET conversation_id=$3 WHERE id=ANY($1::bigint[]) AND lease_token=$2",
                    durable_ids, self._durable_token, conv["id"])
            run = await get_runtime().start(conv["id"], "\n\n".join(blocks))
            await run.task
            settled = getattr(run, "status", "completed") == "completed"
        except asyncio.CancelledError:
            raise
        except Exception:
            log.exception("trigger run failed for %s", agent_key)
        finally:
            if durable_ids:
                await pool().execute(
                    "UPDATE agent_trigger_fires SET state=$3,lease_expires_at=NULL WHERE id=ANY($1::bigint[]) AND lease_token=$2",
                    durable_ids, self._durable_token, "completed" if settled else "pending")
                self._durable_ids.difference_update(durable_ids)
            self._trigger_active.get(agent_key, set()).discard(asyncio.current_task())
            self._pump_triggers(agent_key)

    async def _gc_old_logs(self) -> None:
        db = pool()
        if not db:
            return
        cutoff = datetime.now(timezone.utc) - timedelta(days=GC_LOG_RETENTION_DAYS)
        result = await db.execute("DELETE FROM server_logs WHERE created_at < $1", cutoff)
        log.debug("gc_logs: %s", result)

    async def _gc_unreferenced_snapshots(self) -> None:
        from deadfall.evidence.collector import gc_unreferenced_snapshots
        result = await gc_unreferenced_snapshots(GC_SNAPSHOT_UNREFERENCED_DAYS * 24)
        log.debug("gc_snapshots: %s", result)


_scheduler: Optional[Scheduler] = None


def get_scheduler() -> Scheduler:
    global _scheduler
    if _scheduler is None:
        _scheduler = Scheduler()
    return _scheduler
