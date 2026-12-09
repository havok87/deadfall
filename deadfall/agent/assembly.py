from __future__ import annotations

import logging
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
from typing import Any

from deadfall.agent.hooks import HookRegistry
from deadfall.agent.permission import Mode, PermissionContext
from deadfall.agent.prompt import render, runtime_variables
from deadfall.agent.defaults import WRAPUP, GENERIC_WRAPUP, TASK_TIMEOUT_WRAPUP, WRAPUP_TURNS
from deadfall.agent.toolcatalog import ToolCatalog
from deadfall.agent.tools import ToolRegistry
from deadfall.agent.skill_policy import SkillRuntime
from deadfall.db.task_context import (
    get_agent_config,
    get_agent_prompt,
    get_agent_visibility,
    get_exploration_state,
    get_task_constraints,
    get_task_credentials,
    get_task_scope_summary,
)

log = logging.getLogger("deadfall.agent.assembly")


@dataclass
class AgentBundle:
    system_prompt: str
    registry: ToolRegistry
    hooks: HookRegistry
    permission_ctx: PermissionContext
    max_turns: int
    timeout_seconds: int
    preferred_profile: str | None
    wrapup_prompt: str = ""
    wrapup_max_turns: int = WRAPUP_TURNS
    task_timeout_wrapup_prompt: str = ""
    task_timeout_wrapup_max_turns: int = WRAPUP_TURNS
    deadline_unix: float = 0
    catalog: ToolCatalog = field(repr=False, default_factory=ToolCatalog)
    prompt_loader: Callable[[], Awaitable[str]] | None = field(default=None, repr=False)
    skill_runtime: SkillRuntime | None = None

    async def prompt_for_run(self) -> str:
        """Snapshot current instructions without mutating an existing session."""
        return await self.prompt_loader() if self.prompt_loader else self.system_prompt


async def _render_task_prompt(
    *,
    template_text: str,
    task_id: int,
    exploration_id: int,
    agent_key: str,
    data_dir: str,
    proxy_addr: str,
) -> str:
    db = __import__("deadfall.db.connection", fromlist=["pool"]).pool()
    task_row = await db.fetchrow(
        "SELECT * FROM tasks WHERE id = $1",
        task_id,
    )

    from deadfall.db.settings import get_setting

    inject_constraints = await get_setting(
        "constraints_inject_planner" if agent_key == "planner" else "constraints_inject_worker", True
    )
    constraints = await get_task_constraints(exploration_id) if inject_constraints else []
    scope = await get_task_scope_summary(task_id)
    credentials = await get_task_credentials(task_id)
    exploration_state = await get_exploration_state(exploration_id)
    variables = await runtime_variables(data_dir=data_dir, task=dict(task_row) if task_row else None, proxy_addr=proxy_addr)
    variables["exploration_id"] = str(exploration_id)
    variables["task_id"] = str(task_id)
    variables["agent_key"] = agent_key

    system_prompt = render(template_text, variables) if template_text else ""

    sections: list[str] = []
    from deadfall.egress import prompt as noise_prompt
    sections.append(noise_prompt())

    if constraints:
        lines = []
        for c in constraints:
            lines.append(f"- [{c['kind'].upper()}] {c['text']}")
        sections.append("## Constraints\n" + "\n".join(lines))

    if scope:
        lines = []
        for s in scope:
            label = s.get("domain") or s.get("net") or s.get("value") or str(s.get("company_id", ""))
            lines.append(f"- {s['kind']}: {label}")
        sections.append("## Scope\n" + "\n".join(lines))

    if credentials:
        lines = []
        for c in credentials:
            lines.append(f"- {c['domain']} / {c['username']} (password: {c['password']})")
        sections.append("## Credentials\n" + "\n".join(lines))

    goals = exploration_state.get("goals", [])
    intents = exploration_state.get("intents", [])
    facts = exploration_state.get("facts", [])
    if goals or intents or facts:
        from deadfall.agent.untrusted import overview

        sections.append("## Exploration State\n" + overview({**exploration_state, "facts": facts[:20]}))

    from deadfall.db.ledgers import ledger_prompt_block

    ledgers = await ledger_prompt_block(task_id)
    if ledgers:
        sections.append("## Exploitation Ledgers\n" + ledgers)

    if sections:
        from deadfall.llmpool.cache import join_system_prompt

        dynamic_body = "\n\n".join(sections)
        system_prompt = join_system_prompt(system_prompt, dynamic_body) if agent_key == "worker" else (system_prompt + "\n\n" + dynamic_body)
    return system_prompt


async def assemble_agent(
    *,
    task_id: int,
    exploration_id: int,
    agent_key: str,
    pool: Any = None,
    skill_dir: str = "",
    data_dir: str = "",
    proxy_addr: str = "",
) -> AgentBundle:
    db = __import__("deadfall.db.connection", fromlist=["pool"]).pool()

    agent = await get_agent_config(agent_key)
    if agent is None or not agent.get("enabled", True):
        raise ValueError(f"agent not found: {agent_key}")

    agent_id: int = agent["id"]
    template_text = await get_agent_prompt(agent_id, agent.get("current_prompt_id"))
    task_row = await db.fetchrow("SELECT * FROM tasks WHERE id = $1", task_id)
    company_id: int | None = task_row["company_id"] if task_row else None
    visibility = await get_agent_visibility(agent_id)

    from deadfall.skills.loader import load_skills
    from deadfall.skills.visibility import visible_skills

    _skill_allow = visibility.get("skills", [])
    selected = visible_skills(load_skills(skill_dir) if skill_dir else {}, _skill_allow,
                              visibility.get("skills_configured", False))
    gated_servers = sorted({server for skill in selected.values() for server in skill.mcp_names})
    mcp_rows = await db.fetch(
        "SELECT m.* FROM mcp_servers m WHERE m.enabled AND (m.name=ANY($2::text[]) OR EXISTS(SELECT 1 FROM agent_visibility v WHERE v.agent_id=$1 AND v.resource_kind='mcp' AND v.resource_id=m.id AND v.enabled)) ORDER BY m.id",
        agent_id,
        gated_servers,
    )
    custom_tool_rows = await db.fetch(
        "SELECT * FROM tools WHERE enabled AND NOT system AND agents ? $1 ORDER BY key",
        agent_key,
    )

    prompt_additions = ""
    if agent_key in ("planner", "worker") and task_id:
        import os
        from deadfall.db.lessons import for_task, render as render_lessons

        mode = os.environ.get("DEADFALL_RSI_LESSONS", "off").strip().lower()
        if mode in ("shadow", "inject"):
            lessons = await for_task(task_id, limit=8)
            if mode == "inject":
                from deadfall.agent.untrusted import Envelope

                envelope = Envelope()
                prompt_additions += envelope.intro() + envelope.wrap("lessons", render_lessons(lessons))
            for lesson in lessons:
                await db.execute(
                    "INSERT INTO rsi_lesson_usage(lesson_id,task_id,mode) VALUES($1,$2,$3) ON CONFLICT DO NOTHING",
                    lesson["id"],
                    task_id,
                    mode,
                )

    catalog = ToolCatalog()
    registry = await catalog.build_registry(
        agent_key=agent_key,
        agent_id=agent_id,
        exploration_id=exploration_id,
        company_id=company_id,
        task_id=task_id,
        mcp_server_rows=[dict(r) for r in mcp_rows],
        custom_tool_rows=[dict(r) for r in custom_tool_rows],
        skill_dir=skill_dir,
        skill_names=visibility.get("skills", []),
        visibility=visibility,
    )
    prompt_additions += catalog.prompt_additions

    async def load_prompt() -> str:
        from deadfall.agent.untrusted import system_tail

        body = await _render_task_prompt(
            template_text=template_text,
            task_id=task_id,
            exploration_id=exploration_id,
            agent_key=agent_key,
            data_dir=data_dir,
            proxy_addr=proxy_addr,
        ) + prompt_additions
        return system_tail(body, agent_key)

    try:
        system_prompt = await load_prompt()
    except BaseException:
        await catalog.disconnect_mcp()
        raise

    hooks = HookRegistry()

    permission_ctx = PermissionContext(
        mode=Mode.BYPASS,
        working_dir="",
    )

    preferred_profile: str | None = None
    if agent.get("llm_profile_id"):
        profile_row = await db.fetchrow(
            "SELECT name FROM llm_profiles WHERE id = $1",
            agent["llm_profile_id"],
        )
        if profile_row:
            preferred_profile = profile_row["name"]

    return AgentBundle(
        system_prompt=system_prompt,
        registry=registry,
        hooks=hooks,
        permission_ctx=permission_ctx,
        max_turns=agent.get("max_turns", 50),
        timeout_seconds=agent.get("run_seconds", 1200),
        preferred_profile=preferred_profile,
        wrapup_prompt=agent.get("wrapup_prompt") or WRAPUP.get(agent_key, GENERIC_WRAPUP),
        wrapup_max_turns=agent.get("wrapup_max_turns") or WRAPUP_TURNS,
        task_timeout_wrapup_prompt=agent.get("task_timeout_wrapup_prompt") or TASK_TIMEOUT_WRAPUP.get(agent_key, ""),
        task_timeout_wrapup_max_turns=agent.get("task_timeout_wrapup_max_turns") or agent.get("wrapup_max_turns") or WRAPUP_TURNS,
        deadline_unix=task_row["deadline_at"].timestamp() if task_row and task_row["deadline_at"] else 0,
        catalog=catalog,
        prompt_loader=load_prompt,
        skill_runtime=SkillRuntime(task_id, exploration_id, catalog) if agent_key == "worker" else None,
    )
