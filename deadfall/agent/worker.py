from __future__ import annotations

import logging
import time
from dataclasses import dataclass, field
from typing import Any

from deadfall.agent.hooks import HookRegistry
from deadfall.agent.permission import PermissionContext
from deadfall.agent.session import AgentSession
from deadfall.agent.skill_policy import SkillRuntime, SkillSelectionError
from deadfall.agent.tools import ToolRegistry
from deadfall.llmpool.pool import LLMPool

log = logging.getLogger("deadfall.agent.worker")


@dataclass
class IntentResult:
    intent_id: str
    facts: list[dict[str, Any]] = field(default_factory=list)
    assets: list[dict[str, Any]] = field(default_factory=list)
    findings: list[dict[str, Any]] = field(default_factory=list)
    final_text: str = ""
    turns_used: int = 0
    timed_out: bool = False
    stop_reason: str = ""


@dataclass
class WorkerAgent:
    pool: LLMPool
    registry: ToolRegistry
    exploration_id: str
    max_turns: int = 20
    timeout_seconds: float = 600.0
    hooks: HookRegistry | None = None
    permission_ctx: PermissionContext | None = None
    preferred_profile: str | None = None
    wrapup_prompt: str = ""
    wrapup_max_turns: int = 10
    deadline_unix: float = 0
    skill_runtime: SkillRuntime | None = None
    budget_meter: Any = None

    async def execute_intent(
        self,
        intent: dict[str, Any],
        system_prompt: str,
        context_messages: list[dict[str, Any]] | None = None,
    ) -> IntentResult:
        result = IntentResult(intent_id=intent["id"])
        start = time.monotonic()

        if context_messages is None and str(self.exploration_id).isdigit() and str(intent["id"]).isdigit():
            import json
            from deadfall.db.connection import pool
            from deadfall.agent.transcript import load_transcript

            turn_rows = []
            try:
                turn_rows = await pool().fetch(
                    "SELECT role, content FROM session_turns WHERE node_id=$1 ORDER BY turn_index ASC",
                    int(intent["id"]),
                )
            except Exception:
                turn_rows = []
            if turn_rows:
                context_messages = [
                    {
                        "role": r["role"],
                        "content": json.loads(r["content"]) if isinstance(r["content"], str) else r["content"],
                    }
                    for r in turn_rows
                ]
            else:
                previous = await pool().fetchval(
                    "SELECT detail FROM activity WHERE exploration_id=$1 AND node_id=$2 AND kind='transcript' ORDER BY id DESC LIMIT 1",
                    int(self.exploration_id), int(intent["id"]),
                )
                if previous is not None:
                    context_messages = load_transcript(previous)
        if context_messages is not None:
            from deadfall.agent.transcript import validate_messages
            context_messages = validate_messages(context_messages)
        initial_turn_count = len(context_messages or [])
        mandate = (
            f"\n\nCurrent intent mandate (retain throughout this run): {intent.get('description', intent['id'])}\n"
            f"Goal: {intent.get('goal', 'unspecified')}\nScope: {intent.get('scope', 'unspecified')}"
        )
        session = AgentSession(
            pool=self.pool,
            registry=self.registry,
            system_prompt=system_prompt + mandate,
            messages=list(context_messages or []),
            max_turns=self.max_turns,
            hooks=self.hooks,
            permission_ctx=self.permission_ctx,
            preferred_profile=self.preferred_profile,
            run_timeout_seconds=self.timeout_seconds,
            wrapup_prompt=self.wrapup_prompt,
            wrapup_max_turns=self.wrapup_max_turns,
            deadline_unix=self.deadline_unix,
        )

        user_msg = (
            f"Execute this intent: {intent.get('description', intent['id'])}\n"
            f"Goal: {intent.get('goal', 'unspecified')}\n"
            f"Scope: {intent.get('scope', 'unspecified')}"
        )
        if self.skill_runtime:
            import json

            from deadfall.agent.skill_policy import selection

            user_msg += "\nSkill selection: " + json.dumps(selection(intent))

        elapsed = time.monotonic() - start
        remaining = self.timeout_seconds - elapsed
        if remaining <= 0:
            result.timed_out = True
            if self.budget_meter:
                self.budget_meter.finish()
            return result

        import asyncio

        from deadfall.agent.worker_control import register, unregister

        register(intent["id"], session)
        for message in intent.get("messages", []):
            session.pending_messages.append(message)
        try:
            from deadfall.agent.run_context import scope, current
            from pathlib import Path

            context = {
                "intent_id": int(intent["id"]) if str(intent["id"]).isdigit() else None,
                "agent_key": "worker",
                "session_id": f"intent:{intent['id']}",
                "budget_meter": self.budget_meter,
            }
            inherited = current.get()
            if inherited and inherited.work_dir:
                # The persistent per-intent directory is shared by that intent's resumes only.
                root = Path(inherited.work_dir)
                if "intents" in root.parts:
                    root = Path(*root.parts[:root.parts.index("intents")])
                work = root / "intents" / str(intent["id"])
                work.mkdir(parents=True, exist_ok=True)
                context["work_dir"] = str(work)
            if self.skill_runtime:
                context.update(task_id=self.skill_runtime.task_id, exploration_id=self.skill_runtime.exploration_id)
            with scope(**context):
                if self.skill_runtime:
                    try:
                        instructions = await self.skill_runtime.prepare(intent)
                    except SkillSelectionError as exc:
                        result.stop_reason = "skill_blocked"
                        result.final_text = f"Skill prerequisites blocked: {exc}"
                        return result
                    if instructions:
                        session.system_prompt += "\n\n" + instructions
                from deadfall.agent.untrusted import system_tail

                session.system_prompt = system_tail(session.system_prompt, "worker")
                final_text = await session.run("" if context_messages else user_msg)
            result.final_text = final_text
            result.stop_reason = session.stop_reason
            result.timed_out = session.stop_reason == "timeout"
            result.turns_used = len([m for m in session.messages if m.get("role") == "assistant"])
        except asyncio.TimeoutError:
            result.timed_out = True
            log.warning("worker timed out on intent %s", intent["id"])
        finally:
            try:
                if self.budget_meter:
                    self.budget_meter.finish()
                if str(self.exploration_id).isdigit() and str(intent["id"]).isdigit():
                    import json

                    from deadfall.db.connection import pool
                    from deadfall.db.records import insert

                    # Append new turns to session_turns; if compaction shortened the list, replace rows atomically.
                    persisted_turns = False
                    try:
                        async with pool().acquire() as conn, conn.transaction():
                            if len(session.messages) < initial_turn_count:
                                await conn.execute("DELETE FROM session_turns WHERE node_id=$1", int(intent["id"]))
                                start_idx, to_write = 0, session.messages
                            else:
                                start_idx, to_write = initial_turn_count, session.messages[initial_turn_count:]
                            for offset, msg in enumerate(to_write):
                                await conn.execute(
                                    "INSERT INTO session_turns(exploration_id, node_id, turn_index, role, content) "
                                    "VALUES($1, $2, $3, $4, $5::jsonb) ON CONFLICT (node_id, turn_index) DO NOTHING",
                                    int(self.exploration_id),
                                    int(intent["id"]),
                                    start_idx + offset,
                                    str(msg.get("role", "user")),
                                    json.dumps(msg.get("content", ""), default=str),
                                )
                        persisted_turns = True
                    except Exception:
                        log.debug("session_turns append fell back to activity transcript", exc_info=True)
                    if not persisted_turns:
                        await insert(
                            "activity",
                            {
                                "exploration_id": int(self.exploration_id),
                                "node_id": int(intent["id"]),
                                "worker": "worker",
                                "kind": "transcript",
                                "detail": json.dumps(session.messages, default=str),
                            },
                        )
                    if result.final_text:
                        await insert(
                            "activity",
                            {
                                "exploration_id": int(self.exploration_id),
                                "node_id": int(intent["id"]),
                                "worker": "worker",
                                "kind": "result",
                                "summary": result.final_text.split("\n")[0][:200],
                                "detail": result.final_text,
                                "is_error": result.timed_out,
                            },
                        )
            finally:
                unregister(intent["id"])

        result.facts = _extract_from_messages(session.messages, "record_fact")
        result.assets = _extract_from_messages(session.messages, "insert_asset")
        result.findings = _extract_from_messages(session.messages, "insert_finding")

        return result


def _extract_from_messages(messages: list[dict[str, Any]], tool_name: str) -> list[dict[str, Any]]:
    successful = {
        block.get("tool_use_id")
        for msg in messages
        if isinstance(msg.get("content"), list)
        for block in msg["content"]
        if isinstance(block, dict) and block.get("type") == "tool_result" and not block.get("is_error")
    }
    results = []
    for msg in messages:
        content = msg.get("content")
        if not isinstance(content, list):
            continue
        for block in content:
            if (
                isinstance(block, dict)
                and block.get("type") == "tool_use"
                and block.get("name") == tool_name
                and block.get("id") in successful
            ):
                results.append(block.get("input", {}))
    return results
