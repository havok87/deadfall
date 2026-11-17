from __future__ import annotations

import asyncio
import json
import logging
from dataclasses import dataclass, field
from pathlib import Path

from deadfall.agent.session import AgentSession
from deadfall.agent.toolcatalog import ToolCatalog
from deadfall.agent.prompt import load_template, render, runtime_variables
from deadfall.db.connection import pool
from deadfall.db.records import decoded, get, insert
from deadfall.guard.guard import Guard
from deadfall.intercept.engine import get_interceptor

log = logging.getLogger(__name__)


@dataclass
class Run:
    task: asyncio.Task | None = None
    events: list[dict] = field(default_factory=list)
    changed: asyncio.Event = field(default_factory=asyncio.Event)
    done: bool = False
    text: str = ""
    status: str = "running"
    error: str = ""
    task_id: int | None = None

    def emit(self, event):
        self.events.append(event)
        self.changed.set()


class ConversationRuntime:
    def __init__(self, llm_pool, data_dir, skill_dir):
        self.pool = llm_pool
        self.data_dir = data_dir
        self.skill_dir = skill_dir
        self.runs: dict[int, Run] = {}
        self.blocked_tasks: set[int] = set()
        self._start_lock = asyncio.Lock()

    def running(self, ident):
        return ident in self.runs and not self.runs[ident].done

    def task_running(self, task_id):
        return any(run.task_id == task_id and not run.done for run in self.runs.values())

    async def stop_task(self, task_id):
        stopped = False
        for ident, run in list(self.runs.items()):
            if run.task_id == task_id and not run.done:
                stopped = await self.stop(ident) or stopped
        return stopped

    async def block_task(self, task_id):
        async with self._start_lock:
            self.blocked_tasks.add(int(task_id))
        await self.stop_task(int(task_id))

    async def unblock_task(self, task_id):
        async with self._start_lock:
            self.blocked_tasks.discard(int(task_id))

    async def start(self, ident, message, *, task_id=None, main_seg=None, original_message=None):
        operator_message = original_message
        original_message = message if original_message is None else original_message
        async with self._start_lock:
            from deadfall.server.conversation_scope import conversation_binding
            owner, segment = await conversation_binding(ident)
            if owner:
                if task_id is not None and task_id != owner:
                    raise ValueError("conversation belongs to a different task")
                task_id = owner
                if main_seg is None:
                    main_seg = segment
            if task_id:
                task = await get("tasks", task_id)
                unavailable = await pool().fetchval(
                    "SELECT id FROM task_archives WHERE task_id=$1 AND state IN "
                    "('archive_queued','archiving','ready','delete_queued','deleting') LIMIT 1",
                    task_id,
                )
                if (
                    task_id in self.blocked_tasks
                    or not task
                    or task["deleted_at"]
                    or task.get("deleting_at")
                    or task["archived_at"]
                    or unavailable
                ):
                    raise ValueError("task is unavailable while archived, deleting, or being archived")
            if self.running(ident) or (task_id and self.task_running(task_id)):
                raise ValueError("conversation is already running")
            conv = await get("conversations", ident)
            if not conv:
                raise ValueError("conversation not found")
            preferred = conv.get("llm_profile_id")
            if not preferred:
                preferred = await pool().fetchval("SELECT llm_profile_id FROM agents WHERE key=$1", conv["agent_key"])
            if hasattr(self.pool, "candidates"):
                try:
                    await self.pool.candidates(str(preferred) if preferred else None, task_id=task_id, rotate=False)
                except RuntimeError as exc:
                    raise ValueError(str(exc)) from exc
            # Admission and its initial records share the destructive task barrier.
            async with pool().acquire() as conn, conn.transaction():
                if task_id:
                    from deadfall.db.lifecycle import lock_task
                    task = await lock_task(conn, task_id, shared=True)
                conv = decoded(await conn.fetchrow("SELECT * FROM conversations WHERE id=$1 FOR UPDATE", ident))
                if not conv:
                    raise ValueError("conversation not found")
                await insert(
                    "conversation_activities",
                    {"conversation_id": ident, "worker": "user", "kind": "message",
                     "summary": original_message,
                     # Replay needs resolved file paths and reference snapshots;
                     # the summary/judge background retains only the human text.
                     "detail": json.dumps({"role": "user", "content": message})},
                    connection=conn,
                )
                if task_id and conv["agent_key"] == "mainagent":
                    await insert(
                        "activity",
                        {"exploration_id": task["exploration_id"], "worker": "mainagent",
                         "main_seg": main_seg or 0, "kind": "user", "summary": original_message,
                         "detail": original_message},
                        connection=conn,
                    )
            run = Run(task_id=task_id)
            self.runs[ident] = run
            from deadfall.intercept.judge import review_context
            with review_context(user_message=operator_message):
                run.task = asyncio.create_task(
                    self._run(run, conv, message, task_id, main_seg), name=f"conversation-{ident}"
                )
            return run

    async def _run(self, run, conv, message, task_id, main_seg=None):
        from deadfall.agent.run_context import scope

        try:
            work_dir = Path(self.data_dir) / ("tasks" if task_id else "conversations") / str(task_id or conv["id"])
            async with pool().acquire() as conn, conn.transaction():
                if task_id:
                    from deadfall.db.lifecycle import lock_task
                    task = await lock_task(conn, task_id, shared=True)
                else:
                    task = None
                    if not await conn.fetchval("SELECT id FROM conversations WHERE id=$1 FOR SHARE", conv["id"]):
                        raise ValueError("conversation not found")
                work_dir.mkdir(parents=True, exist_ok=True)
            with scope(
                task_id=task_id,
                exploration_id=task["exploration_id"] if task else None,
                conversation_id=conv["id"],
                agent_key=conv["agent_key"],
                session_id=f"conversation:{conv['id']}",
                work_dir=str(work_dir),
                main_seg=main_seg,
            ):
                await self._execute(run, conv, message, task_id)
        except Exception as exc:
            run.status, run.error = "failed", str(exc)
            log.exception("conversation %s failed", conv["id"])
            run.emit({"type": "error", "error": str(exc)})
        finally:
            run.done = True
            run.changed.set()

    async def _execute(self, run, conv, message, task_id):
        catalog = ToolCatalog()
        ident = conv["id"]
        session = None
        status, error = "completed", ""
        try:
            from deadfall.agent.transcript import load_messages
            history = await pool().fetch(
                "SELECT detail FROM conversation_activities WHERE conversation_id=$1 AND kind='message' ORDER BY id",
                ident,
            )
            messages = load_messages(row["detail"] for row in history[:-1])
            agent = await get("agents", conv["agent_key"], key_column="key")
            if not agent or not agent["enabled"]:
                raise ValueError("agent is unavailable")
            task = await get("tasks", task_id) if task_id else None
            eid = task["exploration_id"] if task else 0
            visible = [
                r["resource_id"]
                for r in await pool().fetch(
                    "SELECT resource_id FROM agent_visibility WHERE agent_id=$1 AND resource_kind='mcp' AND enabled",
                    agent["id"],
                )
            ]
            mcp = [
                decoded(r)
                for r in await pool().fetch("SELECT * FROM mcp_servers WHERE id=ANY($1::bigint[]) AND enabled", visible)
            ]
            custom = [
                decoded(r)
                for r in await pool().fetch(
                    "SELECT * FROM tools WHERE NOT system AND enabled AND agents ? $1", agent["key"]
                )
            ]
            from deadfall.db.task_context import get_agent_visibility
            visibility = await get_agent_visibility(agent["id"])
            registry = await catalog.build_registry(
                agent_key=agent["key"],
                agent_id=agent["id"],
                exploration_id=eid,
                company_id=task["company_id"] if task else None,
                task_id=task_id or 0,
                mcp_server_rows=mcp,
                custom_tool_rows=custom,
                skill_dir=self.skill_dir,
                skill_names=visibility["skills"],
                visibility=visibility,
            )
            from deadfall.agent.finding_tools import tools as finding_tools

            if agent["key"] == "retester":
                for tool in finding_tools():
                    if "retest" in tool.name:
                        registry.register(tool)
            try:
                system = await load_template(agent["key"])
            except KeyError:
                system = "Answer the user using the available tools. Do not fabricate results."
            variables = await runtime_variables(data_dir=self.data_dir, task=task)
            variables["agent_key"] = agent["key"]
            system = render(system, variables)
            from deadfall.egress import prompt as noise_prompt
            system += "\n\n" + noise_prompt()
            if catalog.prompt_additions:
                system += catalog.prompt_additions
            if task:
                from deadfall.agent.coldgraph import snapshot_graph
                from deadfall.agent.untrusted import overview

                system += "\nCurrent task:\n" + overview(await snapshot_graph(eid))
            from deadfall.agent.untrusted import system_tail

            system = system_tail(system, agent["key"])
            from deadfall.agent.defaults import WRAPUP, GENERIC_WRAPUP, WRAPUP_TURNS

            session = AgentSession(
                pool=self.pool,
                registry=registry,
                system_prompt=system,
                messages=messages,
                max_turns=agent["max_turns"],
                run_timeout_seconds=agent["run_seconds"],
                wrapup_prompt=agent["wrapup_prompt"] or WRAPUP.get(agent["key"], GENERIC_WRAPUP),
                wrapup_max_turns=agent["wrapup_max_turns"] or WRAPUP_TURNS,
                preferred_profile=str(conv["llm_profile_id"] or agent["llm_profile_id"])
                if conv["llm_profile_id"] or agent["llm_profile_id"]
                else None,
                hooks=Guard(get_interceptor(), task_id=task_id, agent_name=agent["key"], conversation_id=ident,
                            target_only=agent["key"] in ("main", "mainagent", "planner")).hooks(),
            )
            async for chunk in session.run_stream(message):
                if chunk.delta_text:
                    run.text += chunk.delta_text
                    run.emit({"type": "text", "content": chunk.delta_text, "text": chunk.delta_text})
                if chunk.thinking:
                    run.emit({"type": "thinking", "content": chunk.thinking})
        except asyncio.CancelledError:
            status, error = "stopped", "session cancelled"
            run.emit({"type": "cancelled"})
        except Exception as exc:
            status, error = "failed", str(exc)
            log.exception("conversation %s failed", ident)
            run.emit({"type": "error", "error": str(exc), "content": str(exc)})
        finally:
            run.status, run.error = status, error
            if session:
                # Generated history survives ordinary and model-directed compression.
                saved = list(session.generated_messages)
                if saved and saved[0].get("role") == "user" and saved[0].get("content") == message:
                    saved = saved[1:]
                if run.text and not any(m.get("role") == "assistant" for m in saved):
                    saved.append({"role": "assistant", "content": run.text})
                for msg in saved:
                    content = msg.get("content", "")
                    await insert(
                        "conversation_activities",
                        {
                            "conversation_id": ident,
                            "worker": "user" if msg["role"] == "user" else conv["agent_key"],
                            "kind": "message",
                            "summary": content[:2000] if isinstance(content, str) else "",
                            "detail": json.dumps(msg),
                        },
                    )
                if task_id and conv["agent_key"] == "mainagent" and run.text:
                    from deadfall.agent.run_context import activity

                    await activity("text", summary=run.text, detail=run.text)
            from deadfall.agent.finding_tools import finish

            await finish(ident, status, error)
            await catalog.disconnect_mcp()
            run.done = True
            run.emit({"type": "done"})

    async def stop(self, ident):
        if self.running(ident):
            run = self.runs[ident]
            run.task.cancel()
            await asyncio.gather(run.task, return_exceptions=True)
            return True
        return False

    async def close(self):
        for ident in list(self.runs):
            await self.stop(ident)


_runtime: ConversationRuntime | None = None


def set_runtime(runtime):
    global _runtime
    _runtime = runtime


def get_runtime():
    if _runtime is None:
        raise RuntimeError("conversation runtime is not initialized")
    return _runtime


async def event_stream(run, start=0):
    index = start
    while True:
        run.changed.clear()
        while index < len(run.events):
            yield f"id: {index + 1}\ndata: {json.dumps(run.events[index])}\n\n"
            index += 1
        if run.done:
            break
        try:
            await asyncio.wait_for(run.changed.wait(), 15)
        except asyncio.TimeoutError:
            yield ": keepalive\n\n"
