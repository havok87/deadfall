from __future__ import annotations

import logging
import string
import re
from datetime import datetime
from pathlib import Path
from typing import Any

from deadfall.db.connection import pool

log = logging.getLogger("deadfall.agent.prompt")

_cache: dict[str, str] = {}


async def runtime_variables(*, data_dir="", task=None, proxy_addr="", worker_name="worker"):
    """Examples belong in preview only; model prompts receive actual run data."""
    task = task or {}
    variables = {
        "Now": datetime.now().astimezone().strftime("%Y-%m-%d %H:%M:%S %Z"),
        "DataDir": str(Path(data_dir or "data").resolve()),
        "Goal": task.get("goal") or "",
        "EngagementDescription": task.get("description") or "",
        "ProxyAddr": proxy_addr,
        "WorkerName": worker_name,
        "AssetSummary": "",
        "FindingsSummary": "",
    }
    if task.get("id"):
        assets = await pool().fetch(
            "SELECT type,count(*) AS count FROM assets WHERE $1=ANY(task_ids) GROUP BY type ORDER BY type", task["id"]
        )
        findings = await pool().fetch(
            "SELECT severity,count(*) AS count FROM findings WHERE task_id=$1 GROUP BY severity ORDER BY severity",
            task["id"],
        )
        variables["AssetSummary"] = " ".join(f"{r['type']}:{r['count']}" for r in assets)
        variables["FindingsSummary"] = " ".join(f"{r['severity']}:{r['count']}" for r in findings)
    return variables


async def load_template(name: str) -> str:
    if name in _cache:
        return _cache[name]

    row = await pool().fetchrow(
        "SELECT p.template_text FROM agents a JOIN agent_prompts p ON p.agent_id=a.id "
        "WHERE a.key=$1 ORDER BY (p.id=a.current_prompt_id) DESC NULLS LAST, p.version DESC LIMIT 1",
        name.removesuffix("_system"),
    )
    if row is None:
        raise KeyError(f"prompt template not found: {name}")
    _cache[name] = row["template_text"]
    return _cache[name]


def default_template(agent_key: str) -> str:
    import json

    prompts = json.loads((Path(__file__).parents[1] / "resources" / "prompts.json").read_text())
    return prompts.get("mainagent" if agent_key == "main" else agent_key, prompts["assistant"])


def _render(template: str, variables: dict[str, Any]) -> str:
    """Render the stored variable/if/else contract without executing template code."""
    tokens = re.split(r"({{.*?}})", template, flags=re.S)
    frames = []
    output = []
    active = True

    def value(expression):
        expression = expression.strip()
        if expression.startswith("not "):
            return not value(expression[4:])
        if expression in ("true", "false"):
            return expression == "true"
        name = expression.removeprefix(".")
        if not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", name):
            raise ValueError("unsupported template expression: " + expression)
        if name in variables:
            return variables[name]
        if name.lower() in variables:
            return variables[name.lower()]
        raise ValueError("unknown prompt variable: " + name)

    for token in tokens:
        if not token.startswith("{{"):
            if "{{" in token or "}}" in token:
                raise ValueError("unclosed template expression")
            if active:
                output.append(token)
            continue
        expression = token[2:-2].strip().strip("-").strip()
        if expression.startswith("if "):
            condition = bool(value(expression[3:])) if active else False
            frames.append([active, condition, False])
            active = active and condition
        elif expression == "else":
            if not frames or frames[-1][2]:
                raise ValueError("unexpected template else")
            parent, condition, _ = frames[-1]
            frames[-1][2] = True
            active = parent and not condition
        elif expression == "end":
            if not frames:
                raise ValueError("unexpected template end")
            active = frames.pop()[0]
        elif active:
            output.append(str(value(expression)))
    if frames:
        raise ValueError("unterminated template if")
    return string.Template("".join(output)).safe_substitute({k: str(v) for k, v in variables.items()})


def render(template: str, variables: dict[str, Any], *, fallback: str | None = None, strict=False) -> str:
    fallback = fallback if fallback is not None else default_template(str(variables.get("agent_key", "assistant")))
    try:
        return _render(template or fallback, variables)
    except (ValueError, TypeError):
        if strict:
            raise
        log.warning("stored prompt is invalid; using complete built-in prompt")
        try:
            return _render(fallback, variables)
        except (ValueError, TypeError):
            return fallback


async def build_system_prompt(
    template_name: str,
    variables: dict[str, Any],
) -> str:
    role = template_name.removesuffix("_system")
    try:
        tmpl = await load_template(template_name)
    except KeyError:
        tmpl = default_template(role)
    from deadfall.agent.untrusted import system_tail

    return system_tail(render(tmpl, variables, fallback=default_template(role)), role)


def clear_cache() -> None:
    _cache.clear()
