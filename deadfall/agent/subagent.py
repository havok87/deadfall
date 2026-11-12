from __future__ import annotations

import logging
from contextvars import ContextVar
from dataclasses import dataclass, field
from typing import Any

from deadfall.agent.hooks import HookRegistry
from deadfall.agent.session import AgentSession
from deadfall.agent.tools import Tool, ToolRegistry
from deadfall.llmpool.pool import LLMPool

log = logging.getLogger("deadfall.agent.subagent")

_DEPTH_KEY: ContextVar[int] = ContextVar("deadfall_subagent_depth", default=0)


@dataclass
class SubagentDefinition:
    description: str = ""
    prompt: list[str] = field(default_factory=list)
    tools: list[str] = field(default_factory=list)
    permission_mode: str = "acceptEdits"
    max_turns: int = 50


@dataclass
class SubagentConfig:
    pool: LLMPool
    parent_tools: ToolRegistry
    agents: dict[str, SubagentDefinition] = field(default_factory=dict)
    max_depth: int = 3
    hooks: HookRegistry | None = None


def _filter_tools(parent: ToolRegistry, allowed: list[str]) -> ToolRegistry:
    reg = ToolRegistry()
    if not allowed:
        for tool in parent.all():
            reg.register(tool)
    else:
        names = set(allowed)
        for tool in parent.all():
            if tool.name in names:
                reg.register(tool)
    return reg


async def run(
    config: SubagentConfig,
    agent_type: str,
    prompt: str,
    working_dir: str = "",
) -> str:
    defn = config.agents.get(agent_type)
    if defn is None:
        return f"error: unknown agent type {agent_type!r}"

    depth = _DEPTH_KEY.get()
    if depth >= config.max_depth:
        return f"error: max subagent depth ({config.max_depth}) exceeded"

    if config.hooks:
        config.hooks.fire_subagent_start(agent_type)

    filtered = _filter_tools(config.parent_tools, defn.tools)
    system = "\n\n".join(defn.prompt) if defn.prompt else ""

    session = AgentSession(
        pool=config.pool,
        registry=filtered,
        system_prompt=system,
        max_turns=defn.max_turns,
        hooks=config.hooks,
    )

    token = _DEPTH_KEY.set(depth + 1)
    try:
        result = await session.run(prompt)
    finally:
        _DEPTH_KEY.reset(token)

    return result


def agent_tool(config: SubagentConfig) -> Tool:
    agent_names = list(config.agents.keys())
    descriptions = []
    for name, defn in config.agents.items():
        desc = defn.description or name
        descriptions.append(f"- {name}: {desc}")
    desc_block = "\n".join(descriptions)

    async def execute(params: dict[str, Any]) -> str:
        at = params.get("agent_type", "")
        pr = params.get("prompt", "")
        if not at:
            return "error: agent_type is required"
        if not pr:
            return "error: prompt is required"
        return await run(config, at, pr)

    return Tool(
        name="Agent",
        description=f"Spawn a subagent to handle a task.\n\nAvailable agent types:\n{desc_block}",
        input_schema={
            "type": "object",
            "properties": {
                "agent_type": {
                    "type": "string",
                    "enum": agent_names,
                    "description": "The type of agent to spawn",
                },
                "prompt": {
                    "type": "string",
                    "description": "The task for the agent to perform",
                },
            },
            "required": ["agent_type", "prompt"],
        },
        execute=execute,
    )
