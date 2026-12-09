"""Per-run attribution propagated through asyncio tasks without global mutation."""

from __future__ import annotations
from contextvars import ContextVar
from contextlib import contextmanager
from dataclasses import dataclass, replace


@dataclass(frozen=True)
class RunContext:
    task_id: int | None = None
    exploration_id: int | None = None
    conversation_id: int | None = None
    intent_id: int | None = None
    llm_profile_pin: int | None = None
    agent_key: str = ""
    session_id: str = ""
    run_id: str = ""
    work_dir: str = ""
    main_seg: int | None = None
    budget_ledger: object | None = None
    budget_meter: object | None = None
    budget_wrapup: bool = False
    lease_token: str = ""
    tool_use_id: str = ""


current: ContextVar[RunContext | None] = ContextVar("deadfall_run", default=None)


@contextmanager
def scope(**fields):
    token = current.set(replace(current.get() or RunContext(), **fields))
    try:
        yield current.get()
    finally:
        current.reset(token)


async def activity(kind, **fields):
    ctx = current.get()
    if ctx is None:
        return
    from deadfall.db.records import insert

    data = {"worker": ctx.agent_key, "kind": kind, **fields}
    if kind in ("tool_use", "tool_result") and (ctx.run_id or ctx.session_id):
        data["metadata"] = {**(data.get("metadata") or {}), "run_id": ctx.run_id or ctx.session_id}
    if ctx.conversation_id:
        data["conversation_id"] = ctx.conversation_id
        await insert("conversation_activities", data)
    if ctx.exploration_id and (not ctx.conversation_id or ctx.agent_key == "mainagent"):
        data.pop("conversation_id", None)
        data.update(exploration_id=ctx.exploration_id, node_id=ctx.intent_id)
        if ctx.main_seg is not None:
            data["main_seg"] = ctx.main_seg
        await insert("activity", data)


async def tool_usage(name):
    ctx = current.get()
    if ctx is None:
        return
    from deadfall.db.records import insert

    await insert(
        "tool_usage",
        {
            "tool_key": name,
            "agent_key": ctx.agent_key,
            "task_id": ctx.task_id,
            "exploration_id": ctx.exploration_id,
            "intent_id": ctx.intent_id,
            "session_id": ctx.session_id,
        },
    )
