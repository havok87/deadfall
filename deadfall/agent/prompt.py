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


def render(template: str, variables: dict[str, Any]) -> str:
    safe_vars = {k: str(v) for k, v in variables.items()}
    try:
        rendered = string.Template(template).safe_substitute(safe_vars)
        return re.sub(
            r"{{\s*\.?([A-Za-z_][A-Za-z0-9_]*)\s*}}",
            lambda m: safe_vars.get(m[1], safe_vars.get(m[1].lower(), m[0])),
            rendered,
        )
    except Exception:
        log.warning("template render failed, returning raw")
        return template


async def build_system_prompt(
    template_name: str,
    variables: dict[str, Any],
) -> str:
    tmpl = await load_template(template_name)
    from deadfall.agent.untrusted import system_tail

    return system_tail(render(tmpl, variables), template_name.removesuffix("_system"))


def clear_cache() -> None:
    _cache.clear()
