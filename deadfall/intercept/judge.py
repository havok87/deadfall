from __future__ import annotations
import asyncio
import json
from dataclasses import dataclass
from deadfall.db.settings import get_setting


@dataclass
class JudgeConfig:
    enabled: bool = False
    profile_id: int | None = None
    prompt: str = ""
    timeout_seconds: int = 15
    fail_action: str = "allow"


async def judge_tool_call(config, llm_pool, tool_name, tool_input):
    from deadfall.agent.run_context import scope

    async def decide():
        parts = []
        with scope(agent_key="intercept_judge"):
            async for chunk in llm_pool.complete(
                [{"role": "user", "content": json.dumps({"tool": tool_name, "input": tool_input})}],
                system=config.prompt
                or "Review this tool call against the task constraints. Respond with exactly allow or deny.",
                preferred=str(config.profile_id) if config.profile_id else None,
                max_tokens=128,
            ):
                parts.append(chunk.delta_text)
        answer = "".join(parts).strip().lower()
        try:
            parsed = json.loads(answer)
            if isinstance(parsed, dict):
                answer = parsed.get("action", parsed.get("decision", ""))
        except ValueError:
            pass
        return answer if answer in ("allow", "deny", "ask") else config.fail_action

    try:
        return await asyncio.wait_for(decide(), config.timeout_seconds)
    except Exception:
        return config.fail_action


async def load_judge_config():
    data = await get_setting("intercept.judge", {})
    return JudgeConfig(
        enabled=bool(data.get("enabled")),
        profile_id=data.get("llm_profile_id", data.get("profile_id")),
        prompt=data.get("prompt", ""),
        timeout_seconds=data.get("timeout_seconds", 15),
        fail_action=data.get("fail_action", "allow"),
    )
