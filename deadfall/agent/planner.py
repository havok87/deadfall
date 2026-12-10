from __future__ import annotations

import logging
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
from typing import Any

from deadfall.agent.session import AgentSession
from deadfall.agent.worker import WorkerAgent, IntentResult
from deadfall.agent.prompt import build_system_prompt
from deadfall.llmpool.pool import LLMPool
from deadfall.agent.tools import ToolRegistry
from deadfall.agent.graph_nodes import hydrate, text as node_text
from deadfall.agent.hooks import HookRegistry
from deadfall.agent.permission import PermissionContext

log = logging.getLogger("deadfall.agent.planner")


@dataclass
class TodoItem:
    id: str
    description: str
    status: str = "pending"
    assigned_to: str | None = None
    result: IntentResult | None = None


@dataclass
class ExplorationGraph:
    exploration_id: str
    goals: list[dict[str, Any]] = field(default_factory=list)
    intents: list[dict[str, Any]] = field(default_factory=list)
    facts: list[dict[str, Any]] = field(default_factory=list)
    assets: list[dict[str, Any]] = field(default_factory=list)
    hints: list[dict[str, Any]] = field(default_factory=list)
    findings: list[dict[str, Any]] = field(default_factory=list)
    edges: list[dict[str, Any]] = field(default_factory=list)
    source_context: list[dict[str, Any]] = field(default_factory=list)

    def pending_intents(self) -> list[dict[str, Any]]:
        from datetime import datetime, timezone

        now = datetime.now(timezone.utc)
        eligible = [
            (idx, i) for idx, i in enumerate(self.intents) if not i.get("inherited") and (
                i.get("state", "open") in ("open", "pending")
                or i.get("state") == "running" and (
                    i.get("lease_expires_at") is None or i["lease_expires_at"] <= now
                )
            )
        ]
        eligible.sort(key=lambda pair: (-int(pair[1].get("priority") or 0), pair[0]))
        return [item for _, item in eligible]

    def add_fact(self, fact: dict[str, Any]) -> None:
        self.facts.append(fact)

    def add_asset(self, asset: dict[str, Any]) -> None:
        self.assets.append(asset)

    def mark_intent_done(self, intent_id: str) -> None:
        for i in self.intents:
            if i["id"] == intent_id:
                i["state"] = "done"
                break

    def summary(self) -> str:
        lines = [f"exploration: {self.exploration_id}"]
        lines.append(f"goals: {len(self.goals)}")
        lines.append(f"intents: {len(self.intents)} ({len(self.pending_intents())} pending)")
        lines.append(f"facts: {len(self.facts)}")
        lines.append(f"assets: {len(self.assets)}")
        return "\n".join(lines)


@dataclass
class PlannerAgent:
    pool: LLMPool
    registry: ToolRegistry
    graph: ExplorationGraph
    max_rounds: int = 10
    max_concurrent_workers: int = 3
    worker_max_turns: int = 20
    worker_timeout: float = 600.0
    hooks: HookRegistry | None = None
    permission_ctx: PermissionContext | None = None
    preferred_profile: str | None = None
    system_prompt: str = ""
    max_turns: int = 20
    timeout_seconds: float = 0
    wrapup_prompt: str = ""
    wrapup_max_turns: int = 10
    deadline_unix: float = 0
    worker_bundle: Any = None
    prompt_loader: Callable[[], Awaitable[str]] | None = None

    async def _set_planner_state(self, state: str, round_num: int, empty_rounds: int = 0, last_error: str = "") -> None:
        if not str(self.graph.exploration_id).isdigit():
            return
        try:
            from deadfall.db.connection import pool as db_pool

            await db_pool().execute(
                "UPDATE tasks SET planner_state=$2, planner_round=$3, planner_empty_rounds=$4, "
                "planner_last_error=$5, planner_updated_at=now() WHERE exploration_id=$1",
                int(self.graph.exploration_id),
                state,
                int(round_num),
                int(empty_rounds),
                str(last_error or "")[:1000],
            )
        except Exception:
            log.debug("could not persist planner progress state", exc_info=True)

    async def run(self) -> list[IntentResult]:
        from deadfall.agent.run_context import current

        ctx = current.get()
        budget = ctx.budget_ledger if ctx else None
        all_results: list[IntentResult] = []
        empty_rounds = 0
        max_empty_rounds = 2

        await self._set_planner_state("running", 0, 0)
        for round_num in range(self.max_rounds):
            if budget and not budget.can_dispatch():
                await self._set_planner_state("budget_exhausted", round_num, empty_rounds)
                break
            await self._set_planner_state("planning", round_num, empty_rounds)
            if str(self.graph.exploration_id).isdigit():
                from deadfall.agent.graph_compactor import on_planner_round

                await on_planner_round(int(self.graph.exploration_id), self.pool)
            pending = self.graph.pending_intents()
            if not pending:
                open_goals = [g for g in self.graph.goals if g.get("state", "open") != "met"]
                if open_goals:
                    bootstrap = await self._replan(recovery_attempt=empty_rounds)
                    if bootstrap:
                        empty_rounds = 0
                        self.graph.intents.extend(bootstrap)
                        log.info("bootstrapped %d intents from goals", len(bootstrap))
                    else:
                        empty_rounds += 1
                    pending = self.graph.pending_intents()
                if not pending:
                    if open_goals and empty_rounds <= max_empty_rounds:
                        await self._set_planner_state(
                            "recovering_empty_round",
                            round_num,
                            empty_rounds,
                            f"empty planning round {empty_rounds}/{max_empty_rounds}",
                        )
                        continue
                    final_state = "stalled" if open_goals else "done"
                    await self._set_planner_state(final_state, round_num, empty_rounds)
                    log.info("no pending intents, planner %s after %d rounds", final_state, round_num)
                    break

            empty_rounds = 0
            await self._set_planner_state("dispatching", round_num, 0)

            batch = pending[: self.max_concurrent_workers]
            log.info("round %d: dispatching %d intents", round_num, len(batch))

            persistent = self.graph.exploration_id.isdigit()
            if persistent:
                from deadfall.agent.coldgraph import save_graph

                await save_graph(self.graph)

            import asyncio

            async def execute_worker(worker, intent):
                # Resolve instructions when this worker starts, after graph persistence.
                prompt = await self._build_worker_prompt()
                if budget:
                    worker.budget_meter = budget.start_intent()
                    if worker.budget_meter is None:
                        return None
                try:
                    if persistent:
                        from deadfall.agent.coldgraph import claim_intent

                        claimed = await claim_intent(int(self.graph.exploration_id), int(intent["id"]))
                        if claimed is None:
                            return None
                        # Use edits persisted while the prompt was being rendered.
                        intent.clear()
                        intent.update(claimed)
                    else:
                        intent["state"] = "running"
                    from deadfall.agent.run_context import current, scope
                    run_ctx = current.get()
                    task_id = run_ctx.task_id if run_ctx else None
                    pin = (await self.pool.next_worker_profile(task_id)
                           if task_id and not worker.preferred_profile
                           and hasattr(self.pool, "next_worker_profile") else None)
                    if persistent and pin is not None:
                        from deadfall.db.connection import pool as db_pool
                        await db_pool().execute(
                            "INSERT INTO activity(exploration_id,node_id,worker,kind,detail) "
                            "VALUES($1,$2,'worker','llm_profile_pin',$3)",
                            int(self.graph.exploration_id), int(intent["id"]), str(pin),
                        )
                    if persistent:
                        from deadfall.db.intent_leases import heartbeat

                        # Worker finalizers run after its inner scope exits too.
                        with scope(intent_id=int(intent["id"]), lease_token=intent["lease_token"], llm_profile_pin=pin):
                            async with heartbeat(int(intent["id"]), intent["lease_token"]):
                                return await worker.execute_intent(hydrate(intent), prompt)
                    with scope(llm_profile_pin=pin):
                        return await worker.execute_intent(hydrate(intent), prompt)
                finally:
                    if worker.budget_meter:
                        worker.budget_meter.finish()

            tasks = []
            bundle = self.worker_bundle
            for intent in batch:
                worker = WorkerAgent(
                    pool=self.pool,
                    registry=bundle.registry if bundle else self.registry,
                    exploration_id=self.graph.exploration_id,
                    max_turns=bundle.max_turns if bundle else self.worker_max_turns,
                    timeout_seconds=min(self.worker_timeout, bundle.timeout_seconds)
                    if bundle and bundle.timeout_seconds > 0
                    else self.worker_timeout,
                    hooks=bundle.hooks if bundle else self.hooks,
                    permission_ctx=bundle.permission_ctx if bundle else self.permission_ctx,
                    preferred_profile=bundle.preferred_profile if bundle else self.preferred_profile,
                    wrapup_prompt=bundle.wrapup_prompt if bundle else "",
                    wrapup_max_turns=bundle.wrapup_max_turns if bundle else 10,
                    deadline_unix=bundle.deadline_unix if bundle else 0,
                    skill_runtime=bundle.skill_runtime if bundle else None,
                )
                tasks.append(execute_worker(worker, intent))

            results = await asyncio.gather(*tasks, return_exceptions=True)

            for intent, result in zip(batch, results):
                if result is None:
                    # Another dispatcher or operator owns the current state. Do not
                    # write this snapshot back; _replan reloads it for context.
                    self.graph.intents.remove(intent)
                    continue
                if persistent:
                    from deadfall.db.connection import pool

                    persisted = await pool().fetchrow(
                        "SELECT state,blocked_reason,lease_token FROM exploration_nodes WHERE id=$1", int(intent["id"])
                    )
                    if not persisted or persisted["state"] in ("stopped", "paused") or persisted["lease_token"] != intent.get("lease_token"):
                        intent["state"] = persisted["state"] if persisted else "deleted"
                        if persisted:
                            intent["blocked_reason"] = persisted["blocked_reason"]
                        continue
                if isinstance(result, asyncio.CancelledError) or (
                    isinstance(result, IntentResult) and result.stop_reason == "cancelled"
                ):
                    intent["state"] = "stopped"
                    continue
                if isinstance(result, BaseException):
                    log.error("worker failed for intent %s: %s", intent["id"], result)
                    intent["state"] = "blocked"
                    intent["blocked_reason"] = str(result)
                    continue
                if result.stop_reason == "skill_blocked":
                    intent["state"] = "blocked"
                    intent["blocked_reason"] = result.final_text
                elif result.stop_reason == "fail_loop":
                    intent["state"] = "paused"
                    intent["blocked_reason"] = result.final_text or "paused: repeated tool failure loop"
                elif result.timed_out or result.stop_reason in ("max_turns", "budget"):
                    intent["state"] = "exhausted"
                    intent["end_reason"] = result.stop_reason
                else:
                    self.graph.mark_intent_done(intent["id"])
                # Domain tools have already persisted their output with lineage.
                # Transient graphs still need the in-memory extraction.
                if not persistent:
                    for fact in result.facts:
                        self.graph.add_fact(fact)
                    for asset in result.assets:
                        self.graph.add_asset(asset)
                all_results.append(result)

            if persistent:
                await save_graph(self.graph)
            await self._set_planner_state("replanning", round_num, empty_rounds)
            new_intents = await self._replan() if not budget or budget.can_dispatch() else []
            if new_intents:
                empty_rounds = 0
                self.graph.intents.extend(new_intents)
                log.info("replanned: added %d new intents", len(new_intents))
                if persistent:
                    await save_graph(self.graph)
        else:
            await self._set_planner_state("idle", self.max_rounds, empty_rounds)
        return all_results

    async def _build_worker_prompt(self) -> str:
        from deadfall.agent.untrusted import Envelope, system_tail

        env = Envelope()
        recent_facts = self.graph.facts[:20] if self.graph.exploration_id.isdigit() else self.graph.facts[-20:]
        variables = {
            "exploration_summary": self.graph.summary(),
            "goals": "\n".join(node_text(g) for g in self.graph.goals),
            "known_facts": env.wrap("facts", recent_facts),
            "known_assets": env.wrap("assets", self.graph.assets[-20:]),
        }
        if self.worker_bundle:
            prompt = await self.worker_bundle.prompt_for_run()
            if self.worker_bundle.prompt_loader:
                # The refreshed bundle already supplies current goals, facts, and assets.
                # Appending the planner's earlier graph snapshot would duplicate/stale them.
                variables.pop("goals", None)
                variables.pop("known_facts", None)
                variables.pop("known_assets", None)
        else:
            prompt = self.system_prompt
        if prompt:
            return system_tail(prompt + env.intro() + "\n\n".join(f"{k}:\n{v}" for k, v in variables.items()), "worker")
        try:
            return await build_system_prompt("worker_system", variables)
        except (KeyError, RuntimeError):
            return (
                "You are a security testing worker agent. "
                "Execute the given intent using the available tools. "
                "Record findings with insert_finding and assets with insert_asset."
            )

    async def _bootstrap_intents(self) -> list[dict[str, Any]]:
        session = AgentSession(
            pool=self.pool,
            registry=ToolRegistry(),
            system_prompt=(await self.prompt_loader() if self.prompt_loader else self.system_prompt)
            + "\n\n"
            + (
                "You are a planner. Given the exploration goals, generate initial intents "
                "as a JSON array of objects with 'description', 'goal', 'scope', 'state':'open'. "
                "Each intent should be a concrete, actionable step toward a goal."
            ),
            max_turns=1,
            preferred_profile=self.preferred_profile,
        )

        import json

        goals_text = "\n".join(node_text(g) for g in self.graph.goals)
        response = await session.run(f"Goals:\n{goals_text}")

        try:
            start = response.index("[")
            end = response.rindex("]") + 1
            parsed = _parse_intents(json.loads(response[start:end]))
        except (ValueError, json.JSONDecodeError):
            return []

        if not self.graph.exploration_id.isdigit() or not parsed:
            return parsed

        return await self._admit_parsed_intents(parsed)

    async def _replan(self, *, recovery_attempt: int = 0) -> list[dict[str, Any]]:
        if self.graph.exploration_id.isdigit():
            from deadfall.agent.coldgraph import load_graph

            loaded = await load_graph(int(self.graph.exploration_id))
            self.graph.__dict__.update(loaded.__dict__)
        if not (self.graph.goals or self.graph.intents or self.graph.facts or self.graph.assets or self.graph.hints):
            await self._set_planner_state("error", 0, recovery_attempt, "refused empty planning context")
            log.warning("refusing empty planning context for exploration %s", self.graph.exploration_id)
            return []
        from deadfall.agent.skill_instructions import planner_catalog

        skill_prompt = planner_catalog(getattr(self.worker_bundle.catalog, "skills", {})) if self.worker_bundle else ""
        has_add_intent = bool(self.graph.exploration_id.isdigit() and self.registry.get("add_intent"))
        replan_instruction = (
            "You are a planner. Given the exploration state, create concrete new intents using the "
            "`add_intent` tool (with priority, goal, scope, and required_skills/no_skill_reason). "
            "Do not duplicate intents in plain-text JSON if you already created them via `add_intent`. "
            "If no new intents are needed, return an empty array []."
            if has_add_intent
            else (
                "You are a planner. Given the exploration state, suggest new intents "
                "as a JSON array of objects with 'description', 'goal', 'scope', 'state':'open'. "
                "Return an empty array if no new intents are needed."
            )
        )
        session = AgentSession(
            pool=self.pool,
            registry=self.registry,
            system_prompt=(await self.prompt_loader() if self.prompt_loader else self.system_prompt)
            + "\n\n"
            + replan_instruction
            + "\n\n"
            + skill_prompt,
            max_turns=self.max_turns,
            run_timeout_seconds=self.timeout_seconds,
            wrapup_prompt=self.wrapup_prompt,
            wrapup_max_turns=self.wrapup_max_turns,
            deadline_unix=self.deadline_unix,
            hooks=self.hooks,
            permission_ctx=self.permission_ctx,
            preferred_profile=self.preferred_profile,
        )

        import json

        from deadfall.agent.graph_compactor import planning_view
        from deadfall.agent.untrusted import overview, system_tail

        session.system_prompt = system_tail(session.system_prompt, "planner")

        snapshot_text = overview(await planning_view(self.graph))
        if not snapshot_text.strip():
            await self._set_planner_state("error", 0, recovery_attempt, "refused empty planning snapshot")
            return []
        user_msg = "Current graph snapshot:\n" + snapshot_text
        if recovery_attempt > 0:
            user_msg += (
                f"\n\n[Recovery attempt {recovery_attempt}] The previous planning round produced no intents while "
                "goals remain open. Inspect remaining open goals and either propose concrete next intents as JSON "
                "or prove/close completed goals."
            )
        response = await session.run(user_msg)
        if self.graph.exploration_id.isdigit():
            loaded = await load_graph(int(self.graph.exploration_id))
            self.graph.__dict__.update(loaded.__dict__)

        try:
            start = response.index("[")
            end = response.rindex("]") + 1
            parsed = _parse_intents(json.loads(response[start:end]))
        except (ValueError, json.JSONDecodeError):
            return []

        if not self.graph.exploration_id.isdigit() or not parsed:
            return parsed

        return await self._admit_parsed_intents(parsed)


    async def _admit_parsed_intents(self, parsed: list[dict[str, Any]]) -> list[dict[str, Any]]:
        """Enforce admission, scope, intercept, and skill policy on fallback JSON intents."""
        from deadfall.agent.graph_nodes import persisted_payload
        from deadfall.agent.run_context import current as current_run_ctx
        from deadfall.agent.skill_policy import selection as skill_selection, validate_selection
        from deadfall.db.asset_intercept_match import gate_inputs
        from deadfall.db.intent_admission import admit_intent

        eid = int(self.graph.exploration_id)
        ctx = current_run_ctx.get()
        tid = ctx.task_id if ctx else None
        admitted: list[dict[str, Any]] = []
        available_skills = getattr(self.worker_bundle.catalog, "skills", {}) if self.worker_bundle else {}
        for item in parsed:
            payload = persisted_payload(item)
            payload = {**skill_selection(payload), **payload}
            ok, reason = await admit_intent(eid, "intent", payload)
            if not ok:
                log.info("replan JSON intent rejected by admission (%s): %s", reason, node_text(item)[:120])
                continue
            blocked = await gate_inputs(payload, tid)
            if blocked:
                log.info("replan JSON intent blocked by intercept (%s): %s", blocked, node_text(item)[:120])
                continue
            if available_skills:
                try:
                    validate_selection(payload, available_skills)
                except ValueError as exc:
                    log.info("replan JSON intent rejected by skill policy (%s): %s", exc, node_text(item)[:120])
                    continue
            admitted.append({**item, **payload})
        return admitted


def _parse_intents(value: Any) -> list[dict[str, Any]]:
    import uuid

    if not isinstance(value, list):
        return []
    return [
        {**item, "id": f"new-{uuid.uuid4().hex}", "state": "open"}
        for item in value
        if isinstance(item, dict) and node_text(item)
    ]
