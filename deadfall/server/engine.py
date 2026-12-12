from __future__ import annotations

import asyncio
import logging
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Optional

import time
import uuid

from deadfall.agent.assembly import assemble_agent
from deadfall.agent.goals import check_all_goals_met, evaluate_goals
from deadfall.agent.coldgraph import load_graph
from deadfall.agent.session import AgentSession
from deadfall.agent.taskclock import TaskClock
from deadfall.agent.terminalreason import classify
from deadfall.agent.wrapup import run_wrapup
from deadfall.db.connection import pool as db_pool
from deadfall.db.task_outcome import record_outcome
from deadfall.guard.guard import Guard
from deadfall.intercept.engine import Interceptor
from deadfall.llmpool.pool import LLMPool

log = logging.getLogger("deadfall.server.engine")

DEFAULT_MAX_CONCURRENT = 5


class TaskState(str, Enum):
    PENDING = "pending"
    RUNNING = "running"
    PAUSED = "paused"
    STOPPING = "stopping"
    DONE = "done"
    FAILED = "failed"


@dataclass
class RunningTask:
    task_id: int
    state: TaskState = TaskState.PENDING
    handle: Optional[asyncio.Task[None]] = field(default=None, repr=False)
    cancel_event: asyncio.Event = field(default_factory=asyncio.Event, repr=False)
    pause_event: asyncio.Event = field(default_factory=asyncio.Event, repr=False)
    wake_event: asyncio.Event = field(default_factory=asyncio.Event, repr=False)
    run_token: str = field(default_factory=lambda: uuid.uuid4().hex)
    started_monotonic: float | None = field(default=None, repr=False)
    duration_before_run: float = 0.0

    def __post_init__(self) -> None:
        self.pause_event.set()

    def elapsed_duration(self) -> float:
        elapsed = max(0.0, time.monotonic() - self.started_monotonic) if self.started_monotonic is not None else 0.0
        return self.duration_before_run + elapsed


class TaskEngine:
    def __init__(
        self,
        max_concurrent: int = DEFAULT_MAX_CONCURRENT,
        pool: LLMPool | None = None,
        skill_dir: str = "",
        interceptor: Interceptor | None = None,
    ) -> None:
        self._tasks: dict[int, RunningTask] = {}
        self._queue: asyncio.PriorityQueue = asyncio.PriorityQueue()
        self._queue_seq = 0
        self._capacity = asyncio.Condition()
        self._admission_lock = asyncio.Lock()
        self._slots = 0
        self._max_concurrent = max_concurrent
        self._dispatcher_handle: Optional[asyncio.Task[None]] = None
        self._pool = pool
        self._skill_dir = skill_dir
        self.interceptor = interceptor or Interceptor()
        self._worker_runs: dict[int, tuple[int, asyncio.Task]] = {}
        self._supervisors: dict[int, Any] = {}
        self._budgets = {}
        self._shutting_down = False
        self.data_dir = "data"
        self.proxy_addr = ""

    def _enqueue(self, rt: RunningTask, *, priority: int = 0, company_id: int | None = None) -> None:
        self._queue_seq += 1
        company_active = 0
        if company_id is not None:
            company_active = sum(
                1
                for other in self._tasks.values()
                if other.state == TaskState.RUNNING and getattr(other, "company_id", None) == company_id
            )
            rt.company_id = company_id
        rt.priority = int(priority or 0)
        self._queue.put_nowait((-rt.priority, company_active, self._queue_seq, rt))

    async def start(self) -> None:
        if self._dispatcher_handle and not self._dispatcher_handle.done():
            return
        self._dispatcher_handle = asyncio.create_task(self._dispatcher())
        await self.reload_limits()
        rows = await db_pool().fetch(
            "SELECT id FROM tasks WHERE deleted_at IS NULL AND archived_at IS NULL AND NOT paused AND (queued OR status='running') ORDER BY queued_at NULLS LAST,id"
        )
        for row in rows:
            try:
                await self.start_task(row["id"])
            except RuntimeError:
                log.warning("task %d recovery waits for an available model", row["id"])
        log.info("task engine started max_concurrent=%d", self._max_concurrent)

    async def reload_limits(self):
        from deadfall.db.settings import get_setting

        enabled = await get_setting("task_concurrency_enabled", False)
        limit = int(await get_setting("task_concurrency_limit", DEFAULT_MAX_CONCURRENT))
        async with self._capacity:
            self._max_concurrent = max(1, limit) if enabled else 0
            self._capacity.notify_all()

    async def shutdown(self) -> None:
        import os

        self._shutting_down = True
        drain_timeout = max(1.0, float(os.getenv("DEADFALL_SHUTDOWN_DRAIN_SECONDS", "15")))
        handles = []
        if self._dispatcher_handle:
            self._dispatcher_handle.cancel()
            handles.append(self._dispatcher_handle)
        active_task_ids = list(self._tasks.keys())
        for rt in list(self._tasks.values()):
            if rt.handle and not rt.handle.done():
                rt.cancel_event.set()
                rt.handle.cancel()
                handles.append(rt.handle)
        for _, handle in list(self._worker_runs.values()):
            handle.cancel()
            handles.append(handle)
        if handles:
            try:
                await asyncio.wait_for(asyncio.gather(*handles, return_exceptions=True), timeout=drain_timeout)
            except asyncio.TimeoutError:
                log.warning("task engine shutdown drain timed out after %.1fs", drain_timeout)
        # Reopen interrupted running intents cleanly so restarts resume without marking them done/blocked.
        if active_task_ids:
            try:
                await db_pool().execute(
                    "UPDATE exploration_nodes n SET state='open', updated_at=now() "
                    "FROM tasks t WHERE n.exploration_id=t.exploration_id "
                    "AND t.id = ANY($1::bigint[]) AND n.kind='intent' AND n.state='running'",
                    active_task_ids,
                )
            except Exception:
                log.debug("shutdown intent reset skipped", exc_info=True)
        from deadfall.sandbox.runner import get_sandbox_runner

        sandbox = get_sandbox_runner()
        for tid in list(sandbox._proxies.keys()):
            try:
                await sandbox.cleanup_task(tid)
            except Exception:
                log.warning("sandbox cleanup failed on shutdown for task %s", tid, exc_info=True)
        self._dispatcher_handle = None
        self._tasks.clear()
        self._worker_runs.clear()
        self._budgets.clear()
        from deadfall.agent.graph_compactor import shutdown

        await shutdown()
        log.info("task engine shut down")

    async def start_task(self, task_id: int, timeout_seconds: Optional[int] = None, *, mutation=None):
        # Finish the short admission transaction and publish its runtime entry even
        # if the caller disconnects while PostgreSQL is committing.
        return await asyncio.shield(self._admit(task_id, timeout_seconds, mutation))

    async def _admit(self, task_id, timeout_seconds=None, mutation=None):
        from deadfall.db.lifecycle import lock_task

        if self._dispatcher_handle is None or self._dispatcher_handle.done():
            raise RuntimeError("task engine is not running")
        async with self._admission_lock:
            async with db_pool().acquire() as conn, conn.transaction():
                task = await lock_task(conn, task_id)
                prior = self._tasks.get(task_id)
                active = prior and prior.state in (TaskState.PENDING, TaskState.RUNNING) and not prior.cancel_event.is_set()
                result = await mutation(conn, task) if mutation else None
                if active:
                    prior.wake_event.set()
                    return {"queued": task["queued"], "status": task["status"], "mutation": result}
                rt = RunningTask(task_id=task_id)
                await conn.execute(
                    "UPDATE tasks SET queued=true,queued_at=coalesce(queued_at,now()),paused=false,run_token=$2,"
                    "first_run_at=CASE WHEN status='timeout' THEN NULL ELSE first_run_at END,"
                    "deadline_at=CASE WHEN status='timeout' THEN NULL ELSE deadline_at END,"
                    "timeout_seconds=coalesce($3,timeout_seconds),status='created',terminal_reason=NULL,completed_at=NULL WHERE id=$1",
                    task_id, rt.run_token, timeout_seconds)
            if task["status"] in ("done", "timeout", "failed"):
                self._budgets.pop(task_id, None)
            self._tasks[task_id] = rt
            self._enqueue(rt, priority=int(task.get("priority") or 0), company_id=task.get("company_id"))
            return {"queued": True, "status": "created", "mutation": result}

    def wake(self, task_id):
        if rt := self._tasks.get(task_id):
            rt.wake_event.set()
        if sup := self._supervisors.get(task_id):
            sup.notify_work()

    async def _idle(self, rt, seconds=30):
        try:
            await asyncio.wait_for(rt.wake_event.wait(), max(0.001, seconds))
        except asyncio.TimeoutError:
            pass
        finally:
            rt.wake_event.clear()

    async def _save_runtime_before_fencing(self, conn, task_id):
        rt = self._tasks.get(task_id)
        if rt is None or rt.started_monotonic is None:
            return
        # Called under the task row lock, before changing status/run_token.
        # A repeated pause, a completed run or a successor cannot be charged.
        await conn.execute(
            "UPDATE tasks SET duration_seconds=GREATEST(duration_seconds,$2) "
            "WHERE id=$1 AND run_token=$3 AND status='running' AND NOT paused",
            task_id, rt.elapsed_duration(), rt.run_token,
        )

    async def stop_task(self, task_id: int) -> None:
        # The cancellation finalizer is fenced by run_token. Persist the stop
        # before invalidating that token so restart cannot recover it as running.
        async with self._admission_lock:
            async with db_pool().acquire() as conn, conn.transaction():
                task = await conn.fetchrow("SELECT * FROM tasks WHERE id=$1 FOR UPDATE", task_id)
                if task:
                    await self._save_runtime_before_fencing(conn, task_id)
                    await conn.execute(
                        "UPDATE tasks SET run_token='',queued=false,queued_at=NULL,"
                        "status=CASE WHEN deleted_at IS NULL AND deleting_at IS NULL AND archived_at IS NULL "
                        "AND status IN ('created','running','paused') THEN 'paused' ELSE status END,"
                        "paused=CASE WHEN deleted_at IS NULL AND deleting_at IS NULL AND archived_at IS NULL "
                        "AND status IN ('created','running','paused') THEN true ELSE paused END,"
                        "terminal_reason=CASE WHEN deleted_at IS NULL AND deleting_at IS NULL AND archived_at IS NULL "
                        "AND status IN ('created','running','paused') THEN 'cancelled' ELSE terminal_reason END,"
                        "completed_at=CASE WHEN deleted_at IS NULL AND deleting_at IS NULL AND archived_at IS NULL "
                        "AND status IN ('created','running','paused') THEN now() ELSE completed_at END WHERE id=$1",
                        task_id,
                    )
        await self._stop_workers(task_id)
        rt = self._tasks.get(task_id)
        if not rt:
            return
        rt.state = TaskState.STOPPING
        rt.cancel_event.set()
        rt.pause_event.set()
        if rt.handle and not rt.handle.done():
            rt.handle.cancel()
            await asyncio.gather(rt.handle, return_exceptions=True)
        async with self._capacity:
            self._capacity.notify_all()
        log.info("task %d stop requested", task_id)

    async def pause_task(self, task_id):
        from deadfall.db.lifecycle import lock_task

        async with self._admission_lock:
            async with db_pool().acquire() as conn, conn.transaction():
                await lock_task(conn, task_id)
                await self._save_runtime_before_fencing(conn, task_id)
                await conn.execute(
                    "UPDATE tasks SET status='paused',paused=true,queued=false,queued_at=NULL,run_token='',"
                    "paused_at=COALESCE(paused_at,now()),completed_at=NULL WHERE id=$1", task_id)
            rt = self._tasks.get(task_id)
            if rt:
                rt.cancel_event.set()
                rt.pause_event.set()
                rt.wake_event.set()
                rt.state = TaskState.PAUSED
        await self._stop_workers(task_id)
        if rt and rt.handle and not rt.handle.done():
            rt.handle.cancel()
            await asyncio.gather(rt.handle, return_exceptions=True)
        async with self._capacity:
            self._capacity.notify_all()

    async def resume_task(self, task_id):
        await self.start_task(task_id)

    async def _stop_workers(self, task_id):
        handles = [handle for tid, handle in list(self._worker_runs.values()) if tid == task_id]
        for handle in handles:
            handle.cancel()
        if handles:
            await asyncio.gather(*handles, return_exceptions=True)

    def budget_for(self, task_id, *, task_row: dict | None = None):
        from deadfall.agent.budget import from_env, from_task_row

        if task_id not in self._budgets or (task_row is not None and self._budgets.get(task_id) is None):
            self._budgets[task_id] = from_task_row(task_row) if task_row is not None else from_env()
        return self._budgets[task_id]

    def continue_worker(self, task_id, intent_id, message, *, lease_token):
        async def run():
            import json
            from pathlib import Path
            from deadfall.agent.run_context import scope
            from deadfall.agent.graph_nodes import hydrate
            from deadfall.agent.worker import WorkerAgent
            from deadfall.db.intent_leases import heartbeat, finish

            try:
                task = await db_pool().fetchrow("SELECT * FROM tasks WHERE id=$1", task_id)
                leased = await db_pool().fetchrow(
                    "SELECT * FROM exploration_nodes WHERE id=$1 AND exploration_id=$2 "
                    "AND lease_token=$3 AND state='running'",
                    intent_id, task["exploration_id"], lease_token,
                ) if task else None
            except BaseException:
                self._worker_runs.pop(intent_id, None)
                raise
            if not leased:
                self._worker_runs.pop(intent_id, None)
                return
            bundle = None
            state, error = "done", None
            meter = None
            try:
                budget = self.budget_for(task_id, task_row=dict(task))
                if budget:
                    meter = budget.start_intent()
                    if meter is None:
                        state, error = "exhausted", "task budget reached"
                        return
                bundle = await assemble_agent(
                    task_id=task_id,
                    exploration_id=task["exploration_id"],
                    agent_key="worker",
                    pool=self._pool,
                    skill_dir=self._skill_dir,
                    data_dir=self.data_dir,
                    proxy_addr=self.proxy_addr,
                )
                node = await db_pool().fetchrow("SELECT * FROM exploration_nodes WHERE id=$1", intent_id)
                history = await db_pool().fetchval(
                    "SELECT detail FROM activity WHERE node_id=$1 AND kind='transcript' ORDER BY id DESC LIMIT 1",
                    intent_id,
                )
                profile_pin = await db_pool().fetchval(
                    "SELECT detail FROM activity WHERE node_id=$1 AND kind='llm_profile_pin' ORDER BY id DESC LIMIT 1",
                    intent_id,
                )
                intent = hydrate(dict(node))
                intent["messages"] = [message]
                work_dir = Path(self.data_dir) / "tasks" / str(task_id)
                from deadfall.db.lifecycle import lock_task
                async with db_pool().acquire() as conn, conn.transaction():
                    await lock_task(conn, task_id, shared=True)
                    work_dir.mkdir(parents=True, exist_ok=True)
                with scope(
                    task_id=task_id,
                    exploration_id=task["exploration_id"],
                    intent_id=intent_id,
                    agent_key="worker",
                    session_id=f"intent:{intent_id}",
                    work_dir=str(work_dir),
                    budget_ledger=budget,
                    budget_meter=meter,
                    lease_token=lease_token,
                    llm_profile_pin=int(profile_pin) if profile_pin and not bundle.preferred_profile else None,
                ):
                    remaining = (
                        max(0, task["deadline_at"].timestamp() - time.time())
                        if task["deadline_at"] else float("inf")
                    )
                    if remaining <= 0:
                        state = "exhausted"
                        return
                    worker = WorkerAgent(
                        self._pool,
                        bundle.registry,
                        str(task["exploration_id"]),
                        max_turns=bundle.max_turns,
                        timeout_seconds=min(bundle.timeout_seconds or 600, remaining),
                        hooks=Guard(self.interceptor, task_id=task_id, agent_name="worker").hooks(),
                        permission_ctx=bundle.permission_ctx,
                        preferred_profile=bundle.preferred_profile,
                        wrapup_prompt=bundle.wrapup_prompt,
                        wrapup_max_turns=bundle.wrapup_max_turns,
                        deadline_unix=bundle.deadline_unix,
                        skill_runtime=bundle.skill_runtime,
                        budget_meter=meter,
                    )
                    from contextlib import asynccontextmanager

                    @asynccontextmanager
                    async def _maybe_slot():
                        sup = self._supervisors.get(task_id)
                        if sup is not None:
                            async with sup.concurrency.slot():
                                yield
                        else:
                            yield

                    async with _maybe_slot(), heartbeat(intent_id, lease_token):
                        result = await asyncio.wait_for(
                            worker.execute_intent(
                                intent, await bundle.prompt_for_run(), json.loads(history) if history else None
                            ),
                            timeout=remaining,
                        )
                    if result.stop_reason == "skill_blocked":
                        state, error = "blocked", result.final_text
                    elif result.timed_out or result.stop_reason in ("max_turns", "budget"):
                        state = "exhausted"
            except asyncio.CancelledError:
                state = "paused"
            except Exception as exc:
                state, error = "blocked", str(exc)
                log.exception("continued worker %d failed", intent_id)
            finally:
                if meter:
                    meter.finish()
                await finish(intent_id, lease_token, state, error)
                if bundle:
                    await bundle.catalog.disconnect_mcp()
                self._worker_runs.pop(intent_id, None)

        self._worker_runs[intent_id] = (task_id, asyncio.create_task(run(), name=f"continued-worker-{intent_id}"))

    def get_state(self, task_id: int) -> Optional[TaskState]:
        rt = self._tasks.get(task_id)
        return rt.state if rt else None

    @property
    def running_count(self) -> int:
        return sum(1 for rt in self._tasks.values() if rt.state == TaskState.RUNNING)

    @property
    def queued_count(self) -> int:
        return sum(rt.state == TaskState.PENDING and not rt.cancel_event.is_set() for rt in self._tasks.values())

    async def _dispatcher(self) -> None:
        while True:
            _, _, _, rt = await self._queue.get()
            if self._tasks.get(rt.task_id) is not rt or rt.cancel_event.is_set():
                self._queue.task_done()
                continue
            try:
                if self._pool is None:
                    raise RuntimeError("no model pool")
                await self._pool.candidates(task_id=rt.task_id, rotate=False)
            except (ValueError, RuntimeError):
                # Admission remains durable while configuration is repaired.
                await self._idle(rt, 1)
                self._enqueue(rt, priority=getattr(rt, "priority", 0), company_id=getattr(rt, "company_id", None))
                self._queue.task_done()
                continue
            async with self._capacity:
                await self._capacity.wait_for(
                    lambda: rt.cancel_event.is_set() or not self._max_concurrent or self._slots < self._max_concurrent
                )
                if rt.cancel_event.is_set():
                    self._queue.task_done()
                    continue
                self._slots += 1
            rt.handle = asyncio.create_task(self._run_task(rt))

    async def _run_task(self, rt: RunningTask) -> None:
        rt.state = TaskState.RUNNING
        try:
            from pathlib import Path
            from deadfall.agent.run_context import scope
            from deadfall.config.config import base_dir

            from deadfall.db.lifecycle import lock_task
            async with db_pool().acquire() as conn, conn.transaction():
                row = await lock_task(conn, rt.task_id)
                if row["run_token"] != rt.run_token or row["paused"]:
                    return
                work_dir = Path(getattr(self, "data_dir", base_dir() / "data")) / "tasks" / str(rt.task_id)
                work_dir.mkdir(parents=True, exist_ok=True)
            with scope(
                task_id=rt.task_id,
                exploration_id=row["exploration_id"],
                agent_key="planner",
                session_id=f"task:{rt.task_id}",
                work_dir=str(work_dir),
                budget_ledger=self.budget_for(rt.task_id),
            ):
                await self._execute_agents(rt)
            rt.state = TaskState.DONE
        except asyncio.CancelledError:
            rt.state = TaskState.PAUSED
        except Exception:
            log.exception("task %d failed", rt.task_id)
            rt.state = TaskState.FAILED
            await db_pool().execute(
                "UPDATE tasks SET status='failed', completed_at=now(), updated_at=now() WHERE id=$1 AND run_token=$2 AND NOT paused AND deleted_at IS NULL AND deleting_at IS NULL",
                rt.task_id, rt.run_token,
            )
        finally:
            async with self._capacity:
                self._slots -= 1
                self._capacity.notify_all()
            self._queue.task_done()

    async def _execute_agents(self, rt: RunningTask) -> None:
        if not self._pool:
            raise RuntimeError("no LLM pool configured on TaskEngine")

        from deadfall.db.settings import get_setting

        db = db_pool()
        task_row = await db.fetchrow("SELECT * FROM tasks WHERE id = $1", rt.task_id)
        if not task_row:
            raise ValueError(f"task {rt.task_id} not found in DB")

        exploration_id = task_row["exploration_id"]
        exploration_row = await db.fetchrow(
            "SELECT * FROM explorations WHERE id = $1",
            exploration_id,
        )
        if not exploration_row:
            raise ValueError(f"exploration {exploration_id} not found")

        task_row = await db.fetchrow(
            "UPDATE tasks SET status='running',queued=false,paused=false,"
            "deadline_at=CASE WHEN timeout_seconds<=0 THEN NULL "
            "WHEN deadline_at IS NOT NULL THEN deadline_at+CASE WHEN paused_at IS NULL THEN interval '0' "
            "ELSE now()-paused_at END "
            "ELSE COALESCE(first_run_at,now())+timeout_seconds*interval '1 second' END,"
            "first_run_at=COALESCE(first_run_at,now()),paused_at=NULL,run_token=$2,updated_at=now() WHERE id=$1 "
            "AND (run_token=$2 OR run_token='') AND NOT paused AND deleted_at IS NULL AND deleting_at IS NULL AND archived_at IS NULL RETURNING *",
            rt.task_id, rt.run_token,
        )
        if task_row is None:
            return

        rt.duration_before_run = task_row["duration_seconds"] or 0.0
        rt.started_monotonic = time.monotonic()
        bundle = None
        worker_bundle = None
        wrapup_max_seconds = int(await get_setting("wrapup_max_seconds", 180))
        clock = TaskClock(
            timeout_seconds=task_row.get("timeout_seconds", 0),
            max_turns=0,
            deadline_unix=task_row["deadline_at"].timestamp() if task_row["deadline_at"] else 0,
            wrapup_max_seconds=wrapup_max_seconds,
        )
        clock.start()

        cancelled = False
        error: Exception | None = None
        goals_met = False
        budget_ended = False
        try:
            bundle = await assemble_agent(
                task_id=rt.task_id,
                exploration_id=exploration_id,
                agent_key="planner",
                pool=self._pool,
                skill_dir=self._skill_dir,
                data_dir=self.data_dir,
                proxy_addr=self.proxy_addr,
            )
            worker_bundle = await assemble_agent(
                task_id=rt.task_id,
                exploration_id=exploration_id,
                agent_key="worker",
                pool=self._pool,
                skill_dir=self._skill_dir,
                data_dir=self.data_dir,
                proxy_addr=self.proxy_addr,
            )

            await self.interceptor.load_rules_from_db()
            from deadfall.agent.goal_decomposition import initialize as initialize_goals

            budget = self.budget_for(rt.task_id, task_row=dict(task_row))
            # Goal extraction shares the task ledger. Preserve the existing
            # reserved wrap-up path when there is already no work budget.
            if budget is None or budget.can_dispatch():
                await initialize_goals(rt.task_id, bundle, self._pool, data_dir=self.data_dir,
                                       skill_dir=self._skill_dir, proxy_addr=self.proxy_addr)
            guard = Guard(interceptor=self.interceptor, task_id=rt.task_id, agent_name="worker")
            worker_bundle.hooks = guard.hooks()
            bundle.hooks = Guard(interceptor=self.interceptor, task_id=rt.task_id, agent_name="planner", target_only=True).hooks()

            clock.wrapup_prompt = bundle.task_timeout_wrapup_prompt or bundle.wrapup_prompt
            clock.wrapup_max_turns = bundle.task_timeout_wrapup_max_turns

            from deadfall.agent.supervisor import TaskSupervisor

            supervisor = TaskSupervisor(
                task_id=rt.task_id,
                exploration_id=exploration_id,
                pool=self._pool,
                planner_bundle=bundle,
                worker_bundle=worker_bundle,
                clock=clock,
                budget=budget,
                max_workers=int(await get_setting("workers", 3)),
                cancel_event=rt.cancel_event,
                pause_event=rt.pause_event,
                wake_event=rt.wake_event,
            )
            self._supervisors[rt.task_id] = supervisor
            try:
                remaining = clock.remaining_seconds()
                if remaining < float("inf"):
                    await asyncio.wait_for(supervisor.run(), max(0.001, remaining))
                else:
                    await supervisor.run()
            except asyncio.TimeoutError:
                pass
            finally:
                self._supervisors.pop(rt.task_id, None)

            goals_met = supervisor.goals_met
            budget_ended = supervisor.budget_ended

            if not rt.cancel_event.is_set() and not goals_met:
                if budget and (budget_ended or not budget.can_dispatch()):
                    from deadfall.agent.budget import WRAPUP
                    from deadfall.agent.run_context import scope
                    from deadfall.agent.untrusted import overview
                    from deadfall.agent.graph_compactor import planning_view

                    budget_ended = True
                    if budget.begin_wrapup():
                        session = AgentSession(
                            pool=self._pool, registry=bundle.registry,
                            system_prompt=await bundle.prompt_for_run(),
                            max_turns=bundle.task_timeout_wrapup_max_turns or 2,
                            hooks=bundle.hooks, permission_ctx=bundle.permission_ctx,
                            preferred_profile=bundle.preferred_profile,
                        )
                        graph = await load_graph(exploration_id)
                        with scope(budget_ledger=budget, budget_meter=None, budget_wrapup=True):
                            await asyncio.wait_for(
                                session.run(WRAPUP + "\n" + budget.line() + "\n" + overview(await planning_view(graph))),
                                min(120, max(0.001, clock.remaining_seconds())),
                            )
                elif clock.should_wrapup() and not clock.is_expired():
                    session = AgentSession(
                        pool=self._pool,
                        registry=bundle.registry,
                        system_prompt=await bundle.prompt_for_run(),
                        max_turns=clock.wrapup_max_turns,
                        hooks=bundle.hooks,
                        permission_ctx=bundle.permission_ctx,
                        preferred_profile=bundle.preferred_profile,
                    )
                    await asyncio.wait_for(run_wrapup(session, clock, exploration_id), max(0.001, clock.remaining_seconds()))

        except asyncio.TimeoutError:
            # Wrap-up is bounded by the same task budget.
            pass
        except asyncio.CancelledError:
            cancelled = True
            raise
        except Exception as exc:
            error = exc
            raise
        finally:
            if getattr(self, "_shutting_down", False) and cancelled:
                # Server shutdown drain: do not record a fake failure outcome or close the exploration.
                if bundle is not None:
                    await bundle.catalog.disconnect_mcp()
                if worker_bundle is not None:
                    await worker_bundle.catalog.disconnect_mcp()
            else:
                duration = rt.elapsed_duration()
                goals_met = goals_met or await check_all_goals_met(exploration_id)
                goal_statuses = await evaluate_goals(exploration_id)
                reason = classify(
                    goals_met=goals_met,
                    clock=clock,
                    cancelled=cancelled,
                    error=error,
                    no_pending=True,
                )
                if budget_ended and not cancelled and error is None:
                    from deadfall.agent.terminalreason import TerminalReason

                    reason = TerminalReason.BUDGET
                finding_count = (
                    await db.fetchval(
                        "SELECT count(*) FROM findings WHERE task_id = $1",
                        rt.task_id,
                    )
                    or 0
                )

                await record_outcome(
                    task_id=rt.task_id,
                    reason=reason.value,
                    duration_seconds=duration,
                    finding_count=finding_count,
                    goals_met=sum(1 for g in goal_statuses if g.met),
                    goals_total=len(goal_statuses),
                    run_token=rt.run_token,
                )
                await db.execute(
                    "UPDATE explorations SET status = $1, updated_at = now() WHERE id = $2 "
                    "AND EXISTS(SELECT 1 FROM tasks WHERE exploration_id=$2 AND run_token=$3 AND deleted_at IS NULL AND deleting_at IS NULL AND NOT paused)",
                    "achieved" if goals_met else "failed",
                    exploration_id, rt.run_token,
                )
                if bundle is not None:
                    await bundle.catalog.disconnect_mcp()
                if worker_bundle is not None:
                    await worker_bundle.catalog.disconnect_mcp()
            from deadfall.sandbox.runner import get_sandbox_runner

            sandbox = get_sandbox_runner()
            if sandbox.config.enabled or rt.task_id in sandbox._proxies:
                try:
                    await sandbox.cleanup_task(rt.task_id)
                except Exception:
                    log.warning("sandbox cleanup failed for task %s", rt.task_id, exc_info=True)


_engine: Optional[TaskEngine] = None


def get_engine(
    max_concurrent: int = DEFAULT_MAX_CONCURRENT,
    pool: LLMPool | None = None,
    skill_dir: str = "",
) -> TaskEngine:
    if _engine is None:
        raise RuntimeError("task engine not initialized")
    return _engine


def set_engine(engine: TaskEngine | None) -> None:
    global _engine
    _engine = engine
