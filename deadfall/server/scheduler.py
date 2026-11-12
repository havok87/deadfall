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
        now = datetime.now(timezone.utc)
        rows = await pool().fetch("SELECT * FROM agent_triggers WHERE enabled ORDER BY id")
        for trigger in rows:
            since = trigger["last_fire"] or trigger["created_at"]
            messages = []
            if trigger["interval_sec"] > 0 and (now - since).total_seconds() >= trigger["interval_sec"]:
                messages.append((trigger["interval_message"] or "Scheduled agent run", 0, False))
            checks = [
                (
                    "on_finding",
                    "finding_message",
                    "SELECT id,task_id FROM findings WHERE created_at>$1 AND created_at<=$2",
                ),
                (
                    "on_goal_met",
                    "goal_message",
                    "SELECT n.id,t.id AS task_id FROM exploration_nodes n JOIN tasks t ON t.exploration_id=n.exploration_id WHERE n.kind='goal' AND n.state='met' AND n.updated_at>$1 AND n.updated_at<=$2",
                ),
                (
                    "on_task_timeout",
                    "task_timeout_message",
                    "SELECT id,id AS task_id FROM tasks WHERE status='timeout' AND completed_at>$1 AND completed_at<=$2",
                ),
                (
                    "on_task_create",
                    "task_create_message",
                    "SELECT id,id AS task_id FROM tasks WHERE created_at>$1 AND created_at<=$2",
                ),
            ]
            for flag, key, query in checks:
                if trigger[flag]:
                    for row in await pool().fetch(query, since, now):
                        messages.append(((trigger[key] or flag) + " id=" + str(row["id"]), row["task_id"] or 0, True))
            if trigger["on_tool_call"]:
                names = [s.strip() for s in trigger["tool_names"].split(",") if s.strip()]
                for row in await pool().fetch(
                    "SELECT a.*,t.id AS task_id FROM activity a JOIN tasks t ON t.exploration_id=a.exploration_id WHERE a.kind='tool_result' AND NOT a.is_error AND a.created_at>$1 AND a.created_at<=$2 AND ($3::text[]='{}' OR a.tool=ANY($3))",
                    since,
                    now,
                    names,
                ):
                    messages.append(
                        (
                            (trigger["tool_call_message"] or "Tool completed")
                            + " "
                            + str(row["tool"])
                            + " "
                            + str(row["detail"]),
                            row["task_id"] or 0,
                            True,
                        )
                    )
            for message, task_id, mergeable in messages:
                await self.enqueue_trigger(
                    trigger["agent_key"],
                    "Trigger " + str(trigger["id"]),
                    message,
                    task_id=task_id,
                    mergeable=mergeable,
                )
            if messages or trigger["interval_sec"] == 0:
                await pool().execute("UPDATE agent_triggers SET last_fire=$1 WHERE id=$2", now, trigger["id"])

    async def enqueue_trigger(self, agent_key, title, message, *, task_id=0, mergeable=False):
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
        self._trigger_queues.setdefault(agent_key, []).append(
            {
                "title": title,
                "message": message,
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
                group.extend(queue)
                queue.clear()
            elif cfg["run"] == "serial" and cfg["merge"] == "by_task" and head["mergeable"] and head["task_id"]:
                matches = [item for item in queue if item["mergeable"] and item["task_id"] == head["task_id"]]
                group.extend(matches)
                queue[:] = [item for item in queue if item not in matches]
            handle = asyncio.create_task(self._run_trigger(agent_key, group), name=f"trigger-{agent_key}")
            active.add(handle)

    async def _run_trigger(self, agent_key, group):
        from deadfall.db.records import insert
        from deadfall.server.conversation_runtime import get_runtime

        try:
            blocks, seen = [], set()
            for item in group:
                if item["context"] and item["task_id"] not in seen:
                    blocks.append(item["context"])
                    seen.add(item["task_id"])
                blocks.append(item["message"])
            conv = await insert("conversations", {"agent_key": agent_key, "title": group[0]["title"]})
            run = await get_runtime().start(conv["id"], "\n\n".join(blocks))
            await run.task
        except asyncio.CancelledError:
            raise
        except Exception:
            log.exception("trigger run failed for %s", agent_key)
        finally:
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
        db = pool()
        if not db:
            return
        cutoff = datetime.now(timezone.utc) - timedelta(days=GC_SNAPSHOT_UNREFERENCED_DAYS)
        result = await db.execute(
            "DELETE FROM traffic_evidence_snapshots WHERE unreferenced_at IS NOT NULL AND unreferenced_at < $1",
            cutoff,
        )
        log.debug("gc_snapshots: %s", result)


_scheduler: Optional[Scheduler] = None


def get_scheduler() -> Scheduler:
    global _scheduler
    if _scheduler is None:
        _scheduler = Scheduler()
    return _scheduler
