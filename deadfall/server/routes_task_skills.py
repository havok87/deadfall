"""Task-scoped rollout controls and observed skill prerequisites."""

from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, Request

from deadfall.agent.graph_nodes import hydrate, text
from deadfall.agent.skill_policy import MODES, mode_for_task, selection, validate_selection
from deadfall.db.connection import pool
from deadfall.db.intent_skills import set_selection
from deadfall.db.records import decoded, get, insert
from deadfall.db.settings import delete_setting, get_setting, set_setting
from deadfall.db.task_context import get_agent_config, get_agent_visibility
from deadfall.server.auth import require_auth
from deadfall.skills.loader import load_skills

router = APIRouter(prefix="/api/tasks", tags=["task skills"], dependencies=[Depends(require_auth)])


def display_selection(data):
    """Observation mode can contain malformed model output; keep the UI usable."""
    chosen = selection(data)
    names = chosen["required_skills"]
    chosen["required_skills"] = [n for n in names if isinstance(n, str)] if isinstance(names, list) else []
    for key in ("skill_rationale", "no_skill_reason"):
        if not isinstance(chosen[key], str):
            chosen[key] = ""
    return chosen


async def task_row(task_id):
    task = await get("tasks", task_id)
    if not task or task.get("deleted_at") or task.get("archived_at"):
        raise HTTPException(404, "Task not found or archived")
    return task


async def worker_skills(request):
    from deadfall.config.config import skill_dir

    config = await get_agent_config("worker")
    visibility = await get_agent_visibility(config["id"]) if config else {}
    allowed = visibility.get("skills", [])
    from deadfall.skills.visibility import visible_skills
    return visible_skills(load_skills(request.app.state.skill_dir or skill_dir()), allowed,
                          visibility.get("skills_configured", False))


@router.get("/{task_id}/skills")
async def task_skills(task_id: int, request: Request):
    task = await task_row(task_id)
    catalog = await worker_skills(request)
    rows = await pool().fetch(
        "SELECT * FROM exploration_nodes WHERE exploration_id=$1 AND kind='intent' ORDER BY id DESC",
        task["exploration_id"],
    )
    audits = await pool().fetch(
        "SELECT * FROM activity WHERE exploration_id=$1 AND kind IN ('skill_policy','skill_load') ORDER BY id DESC",
        task["exploration_id"],
    )
    latest, loads = {}, {}
    seen = set()
    for raw in audits:
        row = decoded(raw)
        node_id = row["node_id"]
        event = {**row["metadata"], "at": row["created_at"], "activity_id": row["id"]}
        if row["kind"] == "skill_policy":
            latest.setdefault(node_id, {**event, **display_selection(event)})
        else:
            key = (node_id, event.get("skill"), event.get("source"))
            if key not in seen:
                loads.setdefault(node_id, []).append(event)
                seen.add(key)
    items = []
    for row in rows:
        node = hydrate(decoded(row))
        error = ""
        try:
            validate_selection(node, catalog)
        except ValueError as exc:
            error = str(exc)
        items.append(
            {
                "id": str(node["id"]),
                "summary": text(node),
                "state": node["state"],
            **display_selection(node),
                "selection_error": error,
                "last_run": latest.get(node["id"]),
                "loads": loads.get(node["id"], []),
            }
        )
    return {
        "mode": await mode_for_task(task_id),
        "override": await get_setting(f"skill_policy.task.{task_id}"),
        "default_mode": await get_setting("skill_policy_mode", "shadow"),
        "catalog": [{"name": name, "description": s.description} for name, s in sorted(catalog.items())],
        "intents": items,
    }


@router.put("/{task_id}/skill-policy")
async def update_policy(task_id: int, body: dict):
    task = await task_row(task_id)
    mode = body.get("mode")
    if mode not in (*MODES, "inherit"):
        raise HTTPException(400, "mode must be off, shadow, enforce, or inherit")
    key = f"skill_policy.task.{task_id}"
    if mode == "inherit":
        await delete_setting(key)
    else:
        await set_setting(key, mode)
    await insert(
        "activity",
        {
            "exploration_id": task["exploration_id"],
            "kind": "skill_policy_changed",
            "worker": "human",
            "summary": f"Skill policy changed to {mode}",
            "metadata": {"mode": mode},
        },
    )
    return {"mode": await mode_for_task(task_id)}


@router.put("/{task_id}/intents/{intent_id}/skills")
async def update_selection(task_id: int, intent_id: int, body: dict, request: Request):
    task = await task_row(task_id)
    try:
        result = await set_selection(task["exploration_id"], intent_id, body, available=await worker_skills(request))
    except ValueError as exc:
        raise HTTPException(400, str(exc)) from exc
    await insert(
        "activity",
        {
            "exploration_id": task["exploration_id"],
            "node_id": intent_id,
            "kind": "skill_selection",
            "worker": "human",
            "summary": "Skill prerequisites updated",
            "metadata": selection(result),
        },
    )
    return result
