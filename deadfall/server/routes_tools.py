from __future__ import annotations

import re
import shutil
import sys

from fastapi import APIRouter, Depends, HTTPException, Request

from deadfall.agent.customtool import execute
from deadfall.agent.tools import build_default_registry
from deadfall.db.connection import pool
from deadfall.db.records import decoded, get, insert, update, delete
from deadfall.db.settings import set_setting
from deadfall.mcphttp.client import MCPServer
from deadfall.server.auth import require_auth

router = APIRouter(prefix="/api", tags=["tools"], dependencies=[Depends(require_auth)])


def validate_custom(data):
    if data.get("kind") not in ("command", "script", "http", "shell"):
        raise HTTPException(400, "kind must be command / script / http / shell")
    if data["kind"] == "http" and not data.get("schema", {}).get("properties"):
        raise HTTPException(400, "HTTP tools require a parameter JSON Schema")
    from jsonschema import Draft202012Validator
    from jsonschema.exceptions import SchemaError

    try:
        Draft202012Validator.check_schema(data.get("schema", {}))
    except SchemaError as exc:
        raise HTTPException(400, "invalid JSON Schema") from exc


@router.get("/tools")
async def list_tools():
    rows = await pool().fetch(
        "SELECT t.*, coalesce(u.calls, 0) AS calls "
        "FROM tools t "
        "LEFT JOIN (SELECT tool_key, count(*) AS calls FROM tool_usage GROUP BY tool_key) u "
        "ON u.tool_key = t.key "
        "ORDER BY t.key"
    )
    return {"tools": [decoded(r) for r in rows]}


@router.post("/tools/custom")
async def create_custom(body: dict):
    key = body.get("key", "")
    if not re.fullmatch("[a-z][a-z0-9_]*", key):
        raise HTTPException(400, "invalid tool key")
    if await get("tools", key, key_column="key"):
        raise HTTPException(409, "this key already exists")
    validate_custom(body)
    data = {
        k: body[k]
        for k in ("key", "description", "schema", "agents", "enabled", "kind", "exec", "deferred")
        if k in body
    }
    await insert("tools", {**data, "system": False})
    return {"key": key}


@router.post("/tools/custom/test")
async def test_custom(body: dict, request: Request):
    if body.get("kind") not in ("command", "script", "http"):
        raise HTTPException(400, "kind is not executable")
    return await execute(
        body["kind"],
        body.get("exec", {}),
        body.get("params", {}),
        work_dir=str(request.app.state.data_dir),
        recording_proxy=request.app.state.proxy_addr,
    )


@router.put("/tools/custom/{key}")
async def edit_custom(key: str, body: dict):
    row = await get("tools", key, key_column="key")
    if not row or row["system"]:
        raise HTTPException(400, "only custom tools can be edited")
    data = {k: body[k] for k in ("description", "schema", "agents", "enabled", "kind", "exec", "deferred") if k in body}
    validate_custom({**row, **data})
    await update("tools", key, data, key_column="key")
    return {"ok": True}


@router.delete("/tools/custom/{key}")
async def delete_custom(key: str):
    row = await get("tools", key, key_column="key")
    if not row or row["system"]:
        raise HTTPException(400, "only custom tools can be deleted")
    await delete("tools", key, key_column="key")
    return {"deleted": key}


@router.put("/tools/{key}")
async def edit_tool(key: str, body: dict):
    if not await get("tools", key, key_column="key"):
        raise HTTPException(404, "tool not found")
    if set(body) - {"description", "schema", "agents", "enabled", "deferred"}:
        raise HTTPException(400, "unsupported tool fields")
    await update("tools", key, body, key_column="key")
    return {"ok": True}


@router.post("/tools/{key}/reset")
async def reset_tool(key: str):
    registry = build_default_registry(exploration_id="0")
    tool = registry.get(key)
    if not tool:
        raise HTTPException(400, "no built-in default for this tool")
    await update("tools", key, {"description": tool.description, "schema": tool.input_schema}, key_column="key")
    return {"ok": True}


@router.post("/settings/python/detect")
async def detect_python():
    path = shutil.which("python3") or shutil.which("python") or sys.executable
    if path:
        await set_setting("python_interpreter", path)
    return {"path": path, "python_interpreter": path, "ok": bool(path)}


@router.get("/mcp")
async def list_mcp():
    return {"servers": [decoded(r) for r in await pool().fetch(
        """SELECT m.*,ARRAY(SELECT c.tool_name FROM mcp_tools_cache c WHERE c.server_id=m.id
        ORDER BY c.tool_name) AS tools FROM mcp_servers m ORDER BY m.id"""
    )]}


@router.post("/mcp")
async def save_mcp(body: dict):
    data = dict(body)
    ident = int(data.pop("id", 0) or 0)
    for key in ("created_at", "updated_at"):
        data.pop(key, None)
    current = await get("mcp_servers", ident) if ident else None
    config = {**(current or {}), **data}
    if not config.get("name") or config.get("transport") not in ("stdio", "sse", "http"):
        raise HTTPException(400, "name and supported transport required")
    if not config.get("command" if config["transport"] == "stdio" else "url"):
        raise HTTPException(400, "transport requires command or URL")
    row = await update("mcp_servers", ident, data) if ident else await insert("mcp_servers", data)
    if not row:
        raise HTTPException(404, "MCP server not found")
    return {"id": row["id"]}


@router.delete("/mcp/{ident}")
async def delete_mcp(ident: int):
    async with pool().acquire() as conn, conn.transaction():
        if not await delete("mcp_servers", ident, connection=conn):
            raise HTTPException(404, "MCP server not found")
        await conn.execute("DELETE FROM agent_visibility WHERE resource_kind='mcp' AND resource_id=$1", ident)
    return {"ok": True}


@router.get("/mcp/{ident}/tools")
async def mcp_tools(ident: int):
    if not await get("mcp_servers", ident):
        raise HTTPException(404, "MCP server not found")
    return {
        "tools": [
            decoded(r)
            for r in await pool().fetch(
                "SELECT *,tool_name AS name FROM mcp_tools_cache WHERE server_id=$1 ORDER BY tool_name", ident
            )
        ]
    }


@router.post("/mcp/{ident}/refresh")
async def refresh_mcp(ident: int):
    row = await get("mcp_servers", ident)
    if not row:
        raise HTTPException(404, "MCP server not found")
    server = MCPServer(**{k: row[k] for k in (
        "id", "name", "transport", "command", "args", "env", "url", "insecure", "timeout_seconds"
    )})
    try:
        tools = await server.connect()
        async with pool().acquire() as conn, conn.transaction():
            await conn.execute("DELETE FROM mcp_tools_cache WHERE server_id=$1", ident)
            for tool in tools:
                await insert(
                    "mcp_tools_cache",
                    {
                        "server_id": ident,
                        "tool_name": tool.name,
                        "description": tool.description,
                        "schema": tool.input_schema,
                    },
                    connection=conn,
                )
            await conn.execute(
                "UPDATE mcp_servers SET last_connect_at=now(),last_connect_ok=true,last_connect_err='' WHERE id=$1",
                ident,
            )
    except Exception as exc:
        await pool().execute(
            "UPDATE mcp_servers SET last_connect_at=now(),last_connect_ok=false,last_connect_err=$2 WHERE id=$1",
            ident, str(exc)[:2000],
        )
        raise HTTPException(502, f"MCP discovery failed: {exc}") from exc
    finally:
        await server.disconnect()
    return await mcp_tools(ident)
