from __future__ import annotations

import asyncio
import logging
from dataclasses import dataclass, field
from typing import Any

from deadfall.agent.hooks import HookRegistry
from deadfall.agent.subagent import SubagentConfig, SubagentDefinition, run as subagent_run
from deadfall.agent.tools import Tool, ToolRegistry
from deadfall.llmpool.pool import LLMPool

log = logging.getLogger("deadfall.agent.coordinator")

DEFAULT_WORKER_PROMPT = """You are a worker agent spawned by a coordinator. Complete the task described in the prompt thoroughly and report back a concise summary of what you did and found.
Guidelines:
- Complete the task fully — don't leave it half-done, but don't gold-plate either.
- Use tools proactively: read files, search code, run commands, edit files.
- Be thorough in research: check multiple locations and naming conventions.
- For implementation: make targeted changes and run tests to verify.
- Report back with actionable findings — the coordinator will synthesize your results.
- If you hit errors, investigate and try to fix them before reporting failure."""


@dataclass
class CoordinatorConfig:
    pool: LLMPool
    worker_tools: ToolRegistry
    worker_prompt: list[str] = field(default_factory=lambda: [DEFAULT_WORKER_PROMPT])
    permission_mode: str = "acceptEdits"
    max_turns: int = 50
    max_depth: int = 3
    max_parallel: int = 4
    hooks: HookRegistry | None = None


@dataclass
class WorkerResult:
    task: str
    output: str
    error: str | None = None


def _build_subagent_config(config: CoordinatorConfig) -> SubagentConfig:
    return SubagentConfig(
        pool=config.pool,
        parent_tools=config.worker_tools,
        agents={
            "worker": SubagentDefinition(
                description="A worker agent that completes tasks",
                prompt=config.worker_prompt,
                permission_mode=config.permission_mode,
                max_turns=config.max_turns,
            ),
        },
        max_depth=config.max_depth,
        hooks=config.hooks,
    )


async def run_parallel(config: CoordinatorConfig, tasks: list[str]) -> list[WorkerResult]:
    sem = asyncio.Semaphore(config.max_parallel)
    sa_config = _build_subagent_config(config)

    async def _run_one(task: str) -> WorkerResult:
        async with sem:
            try:
                output = await subagent_run(sa_config, "worker", task)
                return WorkerResult(task=task, output=output)
            except Exception as e:
                return WorkerResult(task=task, output="", error=str(e))

    results = await asyncio.gather(*[_run_one(t) for t in tasks])
    return list(results)


def system_segment(config: CoordinatorConfig) -> str:
    tool_names = [t.name for t in config.worker_tools.all()]
    tool_list = ", ".join(tool_names) if tool_names else "(all tools)"
    return (
        "You are a coordinator agent. You can spawn worker agents to complete tasks in parallel.\n"
        "Use the Agent tool to delegate work to workers. Each worker has access to: "
        f"{tool_list}.\n"
        "Break complex tasks into independent subtasks and delegate them. "
        "Synthesize worker results into a coherent response."
    )


def agent_tool(config: CoordinatorConfig) -> Tool:
    sa_config = _build_subagent_config(config)

    async def execute(params: dict[str, Any]) -> str:
        prompt = params.get("prompt", "")
        if not prompt:
            return "error: prompt is required"
        return await subagent_run(sa_config, "worker", prompt)

    return Tool(
        name="Agent",
        description="Spawn a worker agent to handle a task. The worker will complete the task and report back.",
        input_schema={
            "type": "object",
            "properties": {
                "prompt": {
                    "type": "string",
                    "description": "The task for the worker to perform",
                },
            },
            "required": ["prompt"],
        },
        execute=execute,
    )
