from __future__ import annotations

import json
import re
from pathlib import Path

from fastapi import APIRouter, Depends, HTTPException, Request

from deadfall.agent.prompt import clear_cache, render
from deadfall.agent.defaults import GLOBAL_VARIABLES, WRAPUP, GENERIC_WRAPUP, TASK_TIMEOUT_WRAPUP, WRAPUP_TURNS
from deadfall.db.connection import pool
from deadfall.db.records import decoded, get, insert, update, delete
from deadfall.server.auth import require_auth

router = APIRouter(prefix="/api", tags=["agents"], dependencies=[Depends(require_auth)])
SEEDS = json.loads((Path(__file__).parents[1] / "resources/prompts.json").read_text())
CONFIG_FIELDS = {
    "max_turns",
    "run_seconds",
    "web_search",
    "interactive_shell",
    "llm_profile_id",
    "trigger_run_mode",
    "trigger_merge_mode",
    "trigger_max_parallel",
}


async def agent(key):
    row = await get("agents", key, key_column="key")
    if not row:
        raise HTTPException(404, "agent not found")
    return row


def agent_dto(row):
    result = dict(row)
    result["id"] = str(result["id"])
    if result.get("llm_profile_id") is not None:
        result["llm_profile_id"] = str(result["llm_profile_id"])
    return result


@router.get("/agents")
async def list_agents():
    rows = await pool().fetch(
        "SELECT a.*, (SELECT count(*) FROM agent_visibility v WHERE v.agent_id=a.id AND v.enabled) AS mcp_count,(SELECT count(*) FROM agent_skill_visibility v WHERE v.agent_id=a.id AND v.enabled) AS skill_count,(SELECT count(*) FROM tools t WHERE t.agents ? a.key AND t.enabled) AS tool_count FROM agents a ORDER BY a.id"
    )
    return {"agents": [agent_dto(r) for r in rows]}


@router.post("/agents")
async def create_agent(body: dict):
    key, name = body.get("key", "").strip(), body.get("name", "").strip()
    if not re.fullmatch("[a-z][a-z0-9_]*", key) or not name:
        raise HTTPException(400, "valid key and name required")
    if await get("agents", key, key_column="key"):
        raise HTTPException(409, "this key already exists")
    async with pool().acquire() as conn, conn.transaction():
        row = await insert(
            "agents",
            {
                "key": key,
                "name": name,
                "description": body.get("description", ""),
                "role": "assistant",
                "builtin": False,
            },
            connection=conn,
        )
        prompt = await insert(
            "agent_prompts",
            {"agent_id": row["id"], "version": 1, "template_text": SEEDS["assistant"], "updated_by": "seed"},
            connection=conn,
        )
        await conn.execute("UPDATE agents SET current_prompt_id=$2 WHERE id=$1", row["id"], prompt["id"])
    return agent_dto(row)


@router.get("/agents/{key}")
async def get_agent(key: str):
    row = await agent(key)
    versions = await prompt_versions(key)
    prompt = next(
        (p["template_text"] for p in versions["versions"] if p["id"] == row["current_prompt_id"]),
        versions["versions"][0]["template_text"] if versions["versions"] else "",
    )
    return {
        "agent": agent_dto(row),
        "prompt": prompt,
        **versions,
        **(await variables(key)),
        "visibility": await get_visibility(key),
        "llm_profiles": [
            dict(r) for r in await pool().fetch("SELECT id,name,model,is_default FROM llm_profiles ORDER BY id")
        ],
        "wrapup_prompt": row["wrapup_prompt"],
        "wrapup_default": WRAPUP.get(key, GENERIC_WRAPUP),
        "wrapup_max_turns": row["wrapup_max_turns"],
        "wrapup_max_turns_default": WRAPUP_TURNS,
        "task_timeout_wrapup_supported": row["role"] in ("worker", "planner"),
        "task_timeout_wrapup_prompt": row["task_timeout_wrapup_prompt"],
        "task_timeout_wrapup_default": TASK_TIMEOUT_WRAPUP.get(key, ""),
        "task_timeout_wrapup_max_turns": row["task_timeout_wrapup_max_turns"],
        "task_timeout_wrapup_max_turns_default": row["wrapup_max_turns"] or WRAPUP_TURNS,
    }


@router.patch("/agents/{key}")
async def edit_agent(key: str, body: dict):
    await agent(key)
    if set(body) - {"name", "description", "enabled"}:
        raise HTTPException(400, "unsupported agent fields")
    row = await update("agents", key, body, key_column="key")
    clear_cache()
    return agent_dto(row)


@router.delete("/agents/{key}")
async def delete_agent(key: str):
    row = await agent(key)
    if row["builtin"]:
        raise HTTPException(400, "built-in agents cannot be deleted")
    async with pool().acquire() as conn, conn.transaction():
        await conn.execute("DELETE FROM agent_triggers WHERE agent_key=$1", key)
        await delete("agents", key, key_column="key", connection=conn)
    clear_cache()
    return {"ok": True}


@router.put("/agents/{key}/config")
async def config(key: str, body: dict):
    await agent(key)
    if set(body) - CONFIG_FIELDS:
        raise HTTPException(400, "unsupported config fields")
    if "trigger_run_mode" in body and body["trigger_run_mode"] not in ("serial", "parallel"):
        raise HTTPException(400, "trigger_run_mode must be serial or parallel")
    if "trigger_merge_mode" in body and body["trigger_merge_mode"] not in ("all", "by_task", "none"):
        raise HTTPException(400, "trigger_merge_mode must be all, by_task or none")
    for name in ("max_turns", "run_seconds", "trigger_max_parallel"):
        if name in body:
            if type(body[name]) is not int or body[name] < 0:
                raise HTTPException(400, f"{name} must be a nonnegative integer")
    if body.get("llm_profile_id") is not None:
        body["llm_profile_id"] = int(body["llm_profile_id"])
    await update("agents", key, body, key_column="key")
    clear_cache()
    return {"ok": True, **body}


@router.get("/agents/{key}/prompts")
async def prompt_versions(key: str):
    row = await agent(key)
    return {
        "versions": [
            dict(r)
            for r in await pool().fetch(
                "SELECT *,created_at AS ts FROM agent_prompts WHERE agent_id=$1 ORDER BY version DESC", row["id"]
            )
        ]
    }


async def save_prompt_version(key, template, note="", by="ui"):
    row = await agent(key)
    if not isinstance(template, str) or not template.strip():
        raise HTTPException(400, "template required")
    async with pool().acquire() as conn, conn.transaction():
        await conn.fetchval("SELECT id FROM agents WHERE id=$1 FOR UPDATE", row["id"])
        version = await conn.fetchval(
            "SELECT coalesce(max(version),0)+1 FROM agent_prompts WHERE agent_id=$1", row["id"]
        )
        prompt = await insert(
            "agent_prompts",
            {"agent_id": row["id"], "version": version, "template_text": template, "note": note, "updated_by": by},
            connection=conn,
        )
        await conn.execute("UPDATE agents SET current_prompt_id=$2 WHERE id=$1", row["id"], prompt["id"])
    clear_cache()
    return {"version": version}


@router.put("/agents/{key}/prompt")
async def save_prompt(key: str, body: dict):
    return await save_prompt_version(key, body.get("template"), body.get("note", ""))


@router.post("/agents/{key}/prompt/reset")
async def reset_prompt(key: str):
    if key not in SEEDS:
        raise HTTPException(400, "this agent has no built-in default prompt")
    return await save_prompt_version(key, SEEDS[key], "Restore default", "reset")


async def save_wrapup(key, body, prefix):
    await agent(key)
    data = {prefix + "prompt": body.get("prompt", "")}
    if "max_turns" in body:
        data[prefix + "max_turns"] = max(0, int(body["max_turns"]))
    await update("agents", key, data, key_column="key")
    return {"ok": True}


@router.put("/agents/{key}/wrapup")
async def wrapup(key: str, body: dict):
    return await save_wrapup(key, body, "wrapup_")


@router.post("/agents/{key}/wrapup/reset")
async def reset_wrapup(key: str):
    return await save_wrapup(key, {"prompt": "", "max_turns": 0}, "wrapup_")


@router.put("/agents/{key}/wrapup/task-timeout")
async def timeout_wrapup(key: str, body: dict):
    return await save_wrapup(key, body, "task_timeout_wrapup_")


@router.post("/agents/{key}/wrapup/task-timeout/reset")
async def reset_timeout_wrapup(key: str):
    return await save_wrapup(key, {"prompt": "", "max_turns": 0}, "task_timeout_wrapup_")


@router.get("/agents/{key}/variables")
async def variables(key: str):
    row = await agent(key)
    result = [
        dict(r)
        for r in await pool().fetch(
            """SELECT var_name AS name,coalesce(description,'') AS description,coalesce(example,'') AS example,source
            FROM agent_prompt_vars WHERE agent_id=$1 AND var_name NOT IN ('Now','DataDir') ORDER BY var_name""",
            row["id"],
        )
    ]
    return {"variables": [*result, *GLOBAL_VARIABLES]}


@router.post("/agents/{key}/prompt/preview")
async def preview(key: str, body: dict):
    row = await agent(key)
    template = (
        body.get("template")
        or await pool().fetchval("SELECT template_text FROM agent_prompts WHERE id=$1", row["current_prompt_id"])
        or ""
    )
    samples = {v["name"]: v["example"] or "" for v in (await variables(key))["variables"]}
    samples.update(body.get("sample", {}))
    try:
        return {"rendered": render(template, samples, strict=True)}
    except ValueError as exc:
        raise HTTPException(400, str(exc)) from exc


@router.get("/agents/{key}/triggers")
async def triggers(key: str):
    await agent(key)
    return {
        "triggers": [
            trigger_dto(r) for r in await pool().fetch("SELECT * FROM agent_triggers WHERE agent_key=$1 ORDER BY id", key)
        ]
    }

def trigger_dto(row):
    from deadfall.server.trigger_validation import tool_names
    row = decoded(row)
    row["tool_names"] = tool_names(row["tool_names"])
    return row


@router.post("/agents/{key}/triggers")
async def create_trigger(key: str, body: dict):
    row = await agent(key)
    if row["builtin"]:
        raise HTTPException(400, "triggers are only supported for custom agents")
    data = {k: v for k, v in body.items() if k not in ("id", "created_at", "updated_at", "last_fire", "agent_key")}
    from deadfall.server.trigger_validation import validate
    try:
        data = validate(data)
    except ValueError as exc:
        raise HTTPException(400, str(exc)) from exc
    return trigger_dto(await insert("agent_triggers", {**data, "agent_key": key}))


@router.patch("/triggers/{ident}")
async def edit_trigger(ident: int, body: dict):
    body = {k: v for k, v in body.items() if k not in ("id", "agent_key", "created_at", "updated_at", "last_fire")}
    existing = await get("agent_triggers", ident)
    if not existing:
        raise HTTPException(404, "trigger not found")
    if (await agent(existing["agent_key"]))["builtin"]:
        raise HTTPException(400, "triggers are only supported for custom agents")
    from deadfall.server.trigger_validation import validate
    try:
        body = validate(body, existing)
    except ValueError as exc:
        raise HTTPException(400, str(exc)) from exc
    row = await update("agent_triggers", ident, body)
    if not row:
        raise HTTPException(404, "trigger not found")
    return trigger_dto(row)


@router.delete("/triggers/{ident}")
async def delete_trigger(ident: int):
    if not await delete("agent_triggers", ident):
        raise HTTPException(404, "trigger not found")
    return {"ok": True}


@router.get("/agents/{key}/visibility")
async def get_visibility(key: str):
    row = await agent(key)
    mcp = await pool().fetch(
        "SELECT DISTINCT resource_id FROM agent_visibility WHERE agent_id=$1 AND resource_kind='mcp' AND enabled",
        row["id"],
    )
    skills = await pool().fetch(
        "SELECT skill_name FROM agent_skill_visibility WHERE agent_id=$1 AND enabled ORDER BY skill_name", row["id"]
    )
    from deadfall.db.task_context import get_agent_visibility
    visibility = await get_agent_visibility(row["id"])
    return {"mcp": [r["resource_id"] for r in mcp], "skill": [r["skill_name"] for r in skills],
            "skills_configured": visibility["skills_configured"]}


@router.put("/agents/{key}/visibility")
async def set_visibility(key: str, body: dict):
    row = await agent(key)
    if "skill" in body and (not isinstance(body["skill"], list) or
                           any(not isinstance(name, str) or not name.strip() for name in body["skill"])):
        raise HTTPException(400, "skill must be a list of names")
    async with pool().acquire() as conn, conn.transaction():
        await conn.execute("SELECT id FROM agents WHERE id=$1 FOR UPDATE", row["id"])
        if "mcp" in body:
            await conn.execute("DELETE FROM agent_visibility WHERE agent_id=$1 AND resource_kind='mcp'", row["id"])
            for ident in set(int(i) for i in body["mcp"]):
                if not await conn.fetchval("SELECT id FROM mcp_servers WHERE id=$1", ident):
                    raise HTTPException(400, "MCP server not found")
                await conn.execute(
                    "INSERT INTO agent_visibility(agent_id,resource_kind,resource_id) VALUES($1,'mcp',$2)", row["id"], ident
                )
        if "skill" in body:
            await conn.execute("UPDATE agents SET skill_visibility_configured=true WHERE id=$1", row["id"])
            await conn.execute("UPDATE agent_skill_visibility SET enabled=false WHERE agent_id=$1", row["id"])
            for name in set(body["skill"]):
                await conn.execute(
                    "INSERT INTO agent_skill_visibility(agent_id,skill_name,enabled) VALUES($1,$2,true) "
                    "ON CONFLICT(agent_id,skill_name) DO UPDATE SET enabled=true", row["id"], name)
    return {"ok": True}


@router.get("/visibility/skill/{name}")
async def skill_visibility(name: str):
    return {
        "agents": [
            str(r["agent_id"])
            for r in await pool().fetch(
                "SELECT agent_id FROM agent_skill_visibility WHERE skill_name=$1 AND enabled", name
            )
        ]
    }


@router.post("/visibility/skill/toggle")
async def toggle_skill(body: dict, request: Request):
    if not isinstance(body.get("visible"), bool) or not isinstance(body.get("skill_name"), str) or not body["skill_name"].strip():
        raise HTTPException(400, "skill_name and boolean visible are required")
    try:
        ident = int(body["agent_id"])
    except (ValueError, TypeError, KeyError):
        raise HTTPException(400, "agent_id is required") from None
    async with pool().acquire() as conn, conn.transaction():
        row = await conn.fetchrow("SELECT * FROM agents WHERE id=$1 FOR UPDATE", ident)
        if not row:
            raise HTTPException(404, "agent not found")
        exists = await conn.fetchval("SELECT 1 FROM agent_skill_visibility WHERE agent_id=$1", ident)
        if not row["skill_visibility_configured"] and not exists:
            # Freeze the current all-visible default before applying one toggle.
            # Other installed skills remain available; later additions require an
            # explicit decision once the operator has configured this allowlist.
            from deadfall.skills.loader import load_skills
            from deadfall.config.config import skill_dir
            for name in load_skills(request.app.state.skill_dir or skill_dir()):
                await conn.execute(
                    "INSERT INTO agent_skill_visibility(agent_id,skill_name,enabled) VALUES($1,$2,true)",
                    ident, name)
        await conn.execute("UPDATE agents SET skill_visibility_configured=true WHERE id=$1", ident)
        await conn.execute(
            "INSERT INTO agent_skill_visibility(agent_id,skill_name,enabled) VALUES($1,$2,$3) "
            "ON CONFLICT(agent_id,skill_name) DO UPDATE SET enabled=EXCLUDED.enabled",
            ident, body["skill_name"], body["visible"])
    return {"ok": True}


@router.get("/visibility/{kind}/{ident}")
async def resource_visibility(kind: str, ident: int):
    if kind != "mcp":
        raise HTTPException(400, "unsupported resource kind")
    return {
        "agents": [
            str(r["agent_id"])
            for r in await pool().fetch(
                "SELECT DISTINCT agent_id FROM agent_visibility WHERE resource_kind=$1 AND resource_id=$2 AND enabled",
                kind,
                ident,
            )
        ]
    }


@router.post("/visibility/toggle")
async def toggle_visibility(body: dict):
    if body.get("kind") != "mcp":
        raise HTTPException(400, "unsupported resource kind")
    await pool().execute(
        "INSERT INTO agent_visibility(agent_id,resource_kind,resource_id,enabled) VALUES($1,'mcp',$2,$3) ON CONFLICT(agent_id,resource_kind,resource_id,mcp_tool_name) DO UPDATE SET enabled=EXCLUDED.enabled",
        int(body["agent_id"]),
        int(body["resource_id"]),
        bool(body.get("visible")),
    )
    return {"ok": True}
