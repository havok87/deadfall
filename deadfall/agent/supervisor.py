"""Continuous event-driven task supervisor replacing round-barrier batch execution."""

from __future__ import annotations

import asyncio
import json
import logging
import time
from typing import Any, Callable, Awaitable

from deadfall.agent.backpressure import AdaptiveConcurrencyController
from deadfall.agent.graph_nodes import hydrate, text as node_text
from deadfall.agent.planner import PlannerAgent
from deadfall.agent.run_context import scope
from deadfall.agent.worker import WorkerAgent
from deadfall.observability.otel import span as otel_span

log = logging.getLogger("deadfall.agent.supervisor")


async def record_orchestration_metric(
    *,
    task_id: int,
    exploration_id: int,
    kind: str,
    status: str = "",
    node_id: int | None = None,
    queue_wait_ms: int = 0,
    duration_ms: int = 0,
    turns: int = 0,
    tokens_in: int = 0,
    tokens_out: int = 0,
    cache_read_tokens: int = 0,
    findings_created: int = 0,
    metadata: dict[str, Any] | None = None,
) -> None:
    try:
        from deadfall.db.connection import pool

        await pool().execute(
            "INSERT INTO orchestration_metrics("
            "task_id, exploration_id, node_id, kind, status, queue_wait_ms, duration_ms, "
            "turns, tokens_in, tokens_out, cache_read_tokens, findings_created, metadata"
            ") VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13::jsonb)",
            int(task_id),
            int(exploration_id),
            int(node_id) if node_id is not None else None,
            kind,
            status,
            max(0, int(queue_wait_ms)),
            max(0, int(duration_ms)),
            max(0, int(turns)),
            max(0, int(tokens_in)),
            max(0, int(tokens_out)),
            max(0, int(cache_read_tokens)),
            max(0, int(findings_created)),
            json.dumps(metadata or {}, default=str),
        )
    except Exception:
        log.debug("orchestration_metrics insert skipped", exc_info=True)


class TaskSupervisor:
    """Runs a continuous, priority-ordered worker pool with debounced event-driven replanning."""

    def __init__(
        self,
        *,
        task_id: int,
        exploration_id: int,
        pool: Any,
        planner_bundle: Any,
        worker_bundle: Any,
        clock: Any,
        budget: Any = None,
        max_workers: int = 3,
        replan_debounce_seconds: float = 2.0,
        replan_every_n: int = 3,
        max_empty_replans: int = 2,
        cancel_event: asyncio.Event | None = None,
        pause_event: asyncio.Event | None = None,
        wake_event: asyncio.Event | None = None,
        claim_fn: Callable[[int], Awaitable[dict[str, Any] | None]] | None = None,
        finish_fn: Callable[..., Awaitable[bool]] | None = None,
        execute_fn: Callable[[dict[str, Any], str], Awaitable[Any]] | None = None,
        replan_fn: Callable[[int], Awaitable[int]] | None = None,
        goals_met_fn: Callable[[int], Awaitable[bool]] | None = None,
    ) -> None:
        self.task_id = int(task_id)
        self.exploration_id = int(exploration_id)
        self.pool = pool
        self.planner_bundle = planner_bundle
        self.worker_bundle = worker_bundle
        self.clock = clock
        self.budget = budget
        self.concurrency = AdaptiveConcurrencyController(max_workers=max(1, int(max_workers)))
        self.replan_debounce_seconds = max(0.05, float(replan_debounce_seconds))
        self.replan_every_n = max(1, int(replan_every_n))
        self.max_empty_replans = max(1, int(max_empty_replans))
        self.cancel_event = cancel_event or asyncio.Event()
        self.pause_event = pause_event or asyncio.Event()
        if pause_event is None:
            self.pause_event.set()
        self.wake_event = wake_event or asyncio.Event()

        self._claim_fn = claim_fn
        self._finish_fn = finish_fn
        self._execute_fn = execute_fn
        self._replan_fn = replan_fn
        self._goals_met_fn = goals_met_fn

        self._active_workers: set[asyncio.Task] = set()
        self._replan_event = asyncio.Event()
        self._work_event = asyncio.Event()
        self._completed_since_replan = 0
        self._empty_replans = 0
        self._replan_round = 0
        self._goals_met = False
        self._budget_ended = False

    @property
    def goals_met(self) -> bool:
        return self._goals_met

    @property
    def budget_ended(self) -> bool:
        return self._budget_ended

    def trigger_replan(self) -> None:
        self._replan_event.set()

    def notify_work(self) -> None:
        self._work_event.set()

    async def _check_goals_met(self) -> bool:
        if self._goals_met_fn is not None:
            return await self._goals_met_fn(self.exploration_id)
        from deadfall.agent.goals import check_all_goals_met

        return await check_all_goals_met(self.exploration_id)

    async def _claim_next(self) -> dict[str, Any] | None:
        if self._claim_fn is not None:
            return await self._claim_fn(self.exploration_id)
        from deadfall.db.intent_leases import claim_next_open

        row = await claim_next_open(self.exploration_id)
        return hydrate(dict(row)) if row else None

    async def _finish_intent(self, intent_id: Any, token: str, state: str, error: str | None = None, end_reason: str | None = None) -> None:
        if self._finish_fn is not None:
            await self._finish_fn(intent_id, token, state, error, end_reason=end_reason)
            return
        from deadfall.db.intent_leases import finish

        if str(intent_id).isdigit():
            await finish(int(intent_id), token, state, error, end_reason=end_reason)

    async def _run_replan(self, recovery_attempt: int) -> int:
        with otel_span(
            "supervisor.replan",
            kind="CHAIN",
            attributes={
                "deadfall.task_id": self.task_id,
                "deadfall.exploration_id": self.exploration_id,
                "deadfall.recovery_attempt": recovery_attempt,
                "session.id": f"task:{self.task_id}",
            },
        ) as sp:
            created = await self._run_replan_inner(recovery_attempt)
            sp.set_many({"deadfall.round": self._replan_round, "deadfall.intents_created": created})
            return created

    async def _run_replan_inner(self, recovery_attempt: int) -> int:
        if self._replan_fn is not None:
            return await self._replan_fn(recovery_attempt)
        from deadfall.agent.coldgraph import load_graph, save_graph
        from deadfall.agent.goals import advance_round
        from deadfall.agent.graph_compactor import on_planner_round

        t0 = time.monotonic()
        self._replan_round += 1
        graph = await load_graph(self.exploration_id)
        try:
            await on_planner_round(self.exploration_id, self.pool)
        except Exception:
            log.debug("cold graph round maintenance skipped", exc_info=True)

        before_ids = {i["id"] for i in graph.intents if not i.get("inherited")}
        planner = PlannerAgent(
            pool=self.pool,
            registry=self.planner_bundle.registry,
            graph=graph,
            max_rounds=1,
            max_concurrent_workers=self.concurrency.limit,
            worker_max_turns=self.worker_bundle.max_turns,
            worker_timeout=self.worker_bundle.timeout_seconds or 600.0,
            hooks=self.planner_bundle.hooks,
            permission_ctx=self.planner_bundle.permission_ctx,
            preferred_profile=self.planner_bundle.preferred_profile,
            system_prompt=self.planner_bundle.system_prompt,
            prompt_loader=self.planner_bundle.prompt_for_run,
            max_turns=self.planner_bundle.max_turns,
            timeout_seconds=self.planner_bundle.timeout_seconds,
            wrapup_prompt=self.planner_bundle.wrapup_prompt,
            wrapup_max_turns=self.planner_bundle.wrapup_max_turns,
            deadline_unix=self.clock.deadline_unix if self.clock else 0.0,
            worker_bundle=self.worker_bundle,
        )
        await planner._set_planner_state("replanning", self._replan_round, self._empty_replans)
        with scope(
            task_id=self.task_id,
            exploration_id=self.exploration_id,
            agent_key="planner",
            session_id=f"exp{self.exploration_id}-planner",
            budget_ledger=self.budget,
        ):
            new_intents = await planner._replan(recovery_attempt=recovery_attempt)
        if new_intents:
            graph.intents.extend(new_intents)
            await save_graph(graph)
        after_graph = await load_graph(self.exploration_id)
        after_ids = {i["id"] for i in after_graph.intents if not i.get("inherited")}
        created = len(after_ids - before_ids)
        await advance_round(self.exploration_id)
        if self.clock:
            self.clock.tick()
        dur_ms = int((time.monotonic() - t0) * 1000)
        await record_orchestration_metric(
            task_id=self.task_id,
            exploration_id=self.exploration_id,
            kind="replan",
            status="created" if created > 0 else "empty",
            duration_ms=dur_ms,
            metadata={"created": created, "recovery_attempt": recovery_attempt, "round": self._replan_round},
        )
        return created

    async def _run_worker(self, intent: dict[str, Any]) -> None:
        intent_id = intent["id"]
        lease_token = str(intent.get("lease_token") or "")
        t0 = time.monotonic()
        with otel_span(
            "worker.intent",
            kind="AGENT",
            attributes={
                "deadfall.task_id": self.task_id,
                "deadfall.exploration_id": self.exploration_id,
                "deadfall.intent_id": str(intent_id),
                "deadfall.priority": int(intent.get("priority") or 0),
                "session.id": f"task:{self.task_id}",
                "input.value": node_text(intent)[:1000],
            },
        ) as worker_span:
            await self._run_worker_inner(intent, intent_id, lease_token, t0, worker_span)

    async def _run_worker_inner(
        self, intent: dict[str, Any], intent_id: Any, lease_token: str, t0: float, worker_span: Any
    ) -> None:
        queue_wait_ms = 0
        created_at = intent.get("created_at")
        if created_at is not None and hasattr(created_at, "timestamp"):
            queue_wait_ms = max(0, int((time.time() - created_at.timestamp()) * 1000))

        meter = self.budget.start_intent() if self.budget else None
        if self.budget and meter is None:
            self._budget_ended = True
            await self._finish_intent(intent_id, lease_token, "open")
            return

        state = "done"
        blocked_reason: str | None = None
        end_reason: str | None = None
        result = None

        try:
            async with self.concurrency.slot():
                if self._execute_fn is not None:
                    result = await self._execute_fn(intent, lease_token)
                else:
                    from deadfall.agent.coldgraph import load_graph
                    from deadfall.db.intent_leases import heartbeat

                    graph = await load_graph(self.exploration_id)
                    planner_helper = PlannerAgent(
                        pool=self.pool,
                        registry=self.planner_bundle.registry,
                        graph=graph,
                        worker_bundle=self.worker_bundle,
                    )
                    worker_prompt = await planner_helper._build_worker_prompt()
                    worker = WorkerAgent(
                        pool=self.pool,
                        registry=self.worker_bundle.registry,
                        exploration_id=str(self.exploration_id),
                        max_turns=self.worker_bundle.max_turns,
                        timeout_seconds=self.worker_bundle.timeout_seconds or 600.0,
                        hooks=self.worker_bundle.hooks,
                        permission_ctx=self.worker_bundle.permission_ctx,
                        preferred_profile=self.worker_bundle.preferred_profile,
                        wrapup_prompt=self.worker_bundle.wrapup_prompt,
                        wrapup_max_turns=self.worker_bundle.wrapup_max_turns,
                        deadline_unix=self.clock.deadline_unix if self.clock else 0.0,
                        skill_runtime=getattr(self.worker_bundle, "skill_runtime", None),
                        budget_meter=meter,
                    )
                    if str(intent_id).isdigit() and lease_token:
                        async with heartbeat(int(intent_id), lease_token):
                            with scope(
                                task_id=self.task_id,
                                exploration_id=self.exploration_id,
                                intent_id=int(intent_id),
                                lease_token=lease_token,
                                agent_key="worker",
                            ):
                                result = await worker.execute_intent(intent, worker_prompt)
                    else:
                        result = await worker.execute_intent(intent, worker_prompt)

            stop_reason = getattr(result, "stop_reason", "") if result is not None else ""
            timed_out = bool(getattr(result, "timed_out", False)) if result is not None else False
            final_text = str(getattr(result, "final_text", "") or "") if result is not None else ""
            if stop_reason == "skill_blocked":
                state = "blocked"
                blocked_reason = final_text
            elif stop_reason == "fail_loop":
                state = "paused"
                blocked_reason = final_text or "paused: repeated tool loop"
            elif timed_out or stop_reason in ("max_turns", "budget"):
                state = "exhausted"
                end_reason = stop_reason or "timeout"
            else:
                state = "done"
            await self.concurrency.record_clean_completion()
        except asyncio.CancelledError:
            state = "open" if self.cancel_event.is_set() else "stopped"
            raise
        except Exception as exc:
            msg = str(exc)
            if "429" in msg or "rate" in msg.lower() or "breaker" in msg.lower():
                await self.concurrency.signal_backpressure(msg[:120])
            state = "blocked"
            blocked_reason = msg[:1000]
            log.error("supervisor worker failed for intent %s: %s", intent_id, exc)
        finally:
            if meter is not None:
                meter.finish()
            try:
                await self._finish_intent(intent_id, lease_token, state, blocked_reason, end_reason=end_reason)
            except Exception:
                log.debug("intent finish update skipped for %s", intent_id, exc_info=True)
            dur_ms = int((time.monotonic() - t0) * 1000)
            findings_n = len(getattr(result, "findings", []) or []) if result is not None else 0
            turns_n = int(getattr(result, "turns_used", 0) or 0) if result is not None else 0
            worker_span.set_many(
                {
                    "deadfall.status": state,
                    "deadfall.turns": turns_n,
                    "deadfall.findings_created": findings_n,
                    "deadfall.end_reason": end_reason or "",
                    "output.value": (getattr(result, "final_text", "") or "")[:1000] if result is not None else "",
                }
            )
            await record_orchestration_metric(
                task_id=self.task_id,
                exploration_id=self.exploration_id,
                node_id=int(intent_id) if str(intent_id).isdigit() else None,
                kind="intent",
                status=state,
                queue_wait_ms=queue_wait_ms,
                duration_ms=dur_ms,
                turns=turns_n,
                findings_created=findings_n,
                metadata={"end_reason": end_reason or "", "summary": node_text(intent)[:120]},
            )
            self._completed_since_replan += 1
            if findings_n > 0 or self._completed_since_replan >= self.replan_every_n:
                self._completed_since_replan = 0
                self._replan_event.set()
            self._work_event.set()

    async def _replan_loop(self) -> None:
        while not self.cancel_event.is_set():
            try:
                await asyncio.wait_for(self._replan_event.wait(), timeout=5.0)
            except asyncio.TimeoutError:
                if self._active_workers or self.cancel_event.is_set():
                    continue
            self._replan_event.clear()
            await self.pause_event.wait()
            if self.cancel_event.is_set():
                return
            if self.clock and self.clock.is_expired():
                return
            if self.budget and not self.budget.can_dispatch():
                self._budget_ended = True
                return
            if await self._check_goals_met():
                self._goals_met = True
                self._work_event.set()
                return

            # Debounce rapid worker completions so sibling discoveries coalesce into one replan.
            await asyncio.sleep(self.replan_debounce_seconds)
            self._replan_event.clear()

            if self.cancel_event.is_set():
                return
            recovery = self._empty_replans if not self._active_workers else 0
            try:
                created = await self._run_replan(recovery)
            except asyncio.CancelledError:
                raise
            except Exception:
                log.warning("supervisor replan failed for task %s", self.task_id, exc_info=True)
                created = 0
            if created > 0:
                self._empty_replans = 0
                self._work_event.set()
            elif not self._active_workers:
                self._empty_replans += 1
                if self._empty_replans >= self.max_empty_replans:
                    self._work_event.set()
                    # Exponential backoff before any further replan if no wake/hint arrives.
                    backoff = min(60.0, 15.0 * (2 ** max(0, self._empty_replans - self.max_empty_replans)))
                    try:
                        await asyncio.wait_for(self.wake_event.wait(), timeout=backoff)
                        self.wake_event.clear()
                        self._empty_replans = 0
                        self._replan_event.set()
                    except asyncio.TimeoutError:
                        return

    async def run(self) -> None:
        with otel_span(
            "task.run",
            kind="AGENT",
            attributes={
                "deadfall.task_id": self.task_id,
                "deadfall.exploration_id": self.exploration_id,
                "session.id": f"task:{self.task_id}",
            },
        ) as task_span:
            await self._run_inner()
            task_span.set_many(
                {
                    "deadfall.goals_met": self._goals_met,
                    "deadfall.budget_ended": self._budget_ended,
                    "deadfall.replan_rounds": self._replan_round,
                }
            )

    async def _run_inner(self) -> None:
        replan_task = asyncio.create_task(self._replan_loop(), name=f"task-{self.task_id}-replanner")
        try:
            while not self.cancel_event.is_set():
                await self.pause_event.wait()
                if self.clock and (self.clock.is_expired() or self.clock.should_wrapup()):
                    log.info("task %d reached clock limit/wrapup", self.task_id)
                    break
                if await self._check_goals_met():
                    self._goals_met = True
                    log.info("task %d all goals met", self.task_id)
                    break
                if self.budget and not self.budget.can_dispatch():
                    self._budget_ended = True
                    break

                # Continuously fill free worker slots without waiting for slow stragglers.
                claimed_any = False
                while (
                    not self.cancel_event.is_set()
                    and len(self._active_workers) < self.concurrency.limit
                    and (self.budget is None or self.budget.can_dispatch())
                ):
                    intent = await self._claim_next()
                    if intent is None:
                        break
                    claimed_any = True
                    self._empty_replans = 0
                    worker_task = asyncio.create_task(
                        self._run_worker(intent),
                        name=f"task-{self.task_id}-intent-{intent['id']}",
                    )
                    self._active_workers.add(worker_task)
                    worker_task.add_done_callback(self._active_workers.discard)

                if not claimed_any:
                    if not self._active_workers:
                        if replan_task.done():
                            # Replanner exhausted recovery attempts and exited cleanly.
                            break
                        self._replan_event.set()
                    elif len(self._active_workers) < self.concurrency.limit:
                        # Low-watermark trigger: ask replanner to refill frontier while workers run.
                        self._replan_event.set()

                self._work_event.clear()
                wait_tasks: list[asyncio.Task] = [
                    asyncio.create_task(self._work_event.wait()),
                    asyncio.create_task(self.cancel_event.wait()),
                    asyncio.create_task(self.wake_event.wait()),
                ]
                done, pending = await asyncio.wait(wait_tasks, timeout=2.0, return_when=asyncio.FIRST_COMPLETED)
                for p in pending:
                    p.cancel()
                await asyncio.gather(*pending, return_exceptions=True)
                if self.wake_event.is_set():
                    self.wake_event.clear()
                    self._empty_replans = 0
                    self._replan_event.set()
        finally:
            replan_task.cancel()
            for wt in list(self._active_workers):
                wt.cancel()
            await asyncio.gather(replan_task, *list(self._active_workers), return_exceptions=True)
            self._active_workers.clear()
