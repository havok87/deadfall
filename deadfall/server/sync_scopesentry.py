"""ScopeSentry's MCP-backed data-source API."""

from __future__ import annotations
import json
import asyncio
from contextlib import asynccontextmanager
from fastapi import APIRouter, Depends, HTTPException, Query
from deadfall.db.connection import pool
from deadfall.db.records import decoded, insert, update
from deadfall.db.asset_service import upsert_asset
from deadfall.mcphttp.client import MCPServer
from deadfall.server.auth import require_auth
from deadfall.server.secrets import restore

router = APIRouter(prefix="/api/sync/scopesentry", dependencies=[Depends(require_auth)])


async def source():
    return decoded(await pool().fetchrow("SELECT * FROM mcp_servers WHERE name='ScopeSentry' ORDER BY id LIMIT 1"))


@asynccontextmanager
async def client():
    row = await source()
    if not row or not row["url"]:
        raise HTTPException(502, "ScopeSentry data source is not configured")
    server = MCPServer(
        id=row["id"],
        name=row["name"],
        transport=row["transport"],
        url=row["url"],
        env=row["env"] or {},
        insecure=row["insecure"],
        timeout_seconds=row["timeout_seconds"],
    )
    try:
        await server.connect()
        yield server
    except HTTPException:
        raise
    except Exception as exc:
        raise HTTPException(502, "ScopeSentry request failed: " + type(exc).__name__)
    finally:
        await server.disconnect()


async def call(server, name, args):
    result = await server.call_tool(name, args)
    text = "\n".join(b.get("text", "") for b in result if b.get("type") == "text")
    return json.loads(text)


@router.get("/status")
async def status():
    row = await source()
    data = {"exists": row is not None, "configured": False, "enabled": False, "reachable": False, "tools": []}
    if row:
        data.update(
            configured=bool(row["url"] and any((row["env"] or {}).values())),
            enabled=row["enabled"],
            url=row["url"],
            tools=[
                r["tool_name"]
                for r in await pool().fetch("SELECT tool_name FROM mcp_tools_cache WHERE server_id=$1", row["id"])
            ],
        )
        if data["configured"] and data["enabled"]:
            try:
                async with asyncio.timeout(12), client() as c:
                    data.update(reachable=True, tools=[t.name for t in c.tools])
            except (HTTPException, TimeoutError):
                pass
    return data


@router.post("/datasource")
async def datasource(body: dict | None = None):
    body = body or {}
    old = await source()
    data = (
        {"name": "ScopeSentry", "transport": "http", "env": {"X-API-Key": ""}, "enabled": False, "url": ""}
        if not old
        else {k: old[k] for k in ("name", "transport", "env", "enabled", "url")}
    )
    data["url"] = data.get("url") or ""
    data["env"] = data.get("env") or {}
    if body.get("url"):
        data["url"] = body["url"].strip()
    same = bool(old) and data["url"].rstrip("/") == (old["url"] or "").rstrip("/")
    if old and not same and "api_key" not in body and any(data["env"].values()):
        raise HTTPException(400, "ScopeSentry destination changed; provide or clear its API key")
    if "api_key" in body:
        data["env"] = {"X-API-Key": restore((body["api_key"] or "").strip(),
                                           ((old or {}).get("env") or {}).get("X-API-Key"), allow=same)}
    if data["url"] and not data["url"].startswith(("http://", "https://")):
        raise HTTPException(400, "invalid URL")
    data["enabled"] = bool(data["url"] and any(data["env"].values()))
    row = await update("mcp_servers", old["id"], data) if old else await insert("mcp_servers", data)
    if row["enabled"] and (not old or not old.get("enabled")):
        from deadfall.server.routes_tools import refresh_mcp
        try:
            async with asyncio.timeout(12):
                await refresh_mcp(row["id"])
        except (HTTPException, TimeoutError):
            pass
    return {"id": row["id"], "enabled": row["enabled"]}


@router.get("/projects")
async def projects(page: int = Query(1, ge=1), size: int = Query(50, ge=1, le=500), search: str = ""):
    async with client() as c:
        data = await call(
            c, "list_projects_data", {"pageIndex": page, "pageSize": size, **({"search": search} if search else {})}
        )
    return {"projects": data.get("result", {}).get("All", []), "tag": data.get("tag", {})}


@router.get("/tasks")
async def tasks(page: int = Query(1, ge=1), size: int = Query(50, ge=1, le=500), search: str = ""):
    async with client() as c:
        data = await call(
            c, "list_tasks", {"pageIndex": page, "pageSize": size, **({"search": search} if search else {})}
        )
    return {"tasks": data.get("list", [])}


async def ingest(kind, item):
    if not isinstance(item, dict):
        raise ValueError("asset record must be an object")
    if (kind == "subdomain" and not item.get("host")) or (kind == "app" and not item.get("name")) or (kind == "service" and item.get("service") == "http" and not item.get("url")):
        return None
    if kind == "subdomain":
        asset = {
            "type": "subdomain",
            "domain": item.get("host", ""),
            "record_type": item.get("type", "A"),
            "record_value": item.get("value", []),
        }
    elif kind == "app":
        asset = {
            "type": "app",
            "app_name": item.get("name", ""),
            "category": item.get("category", ""),
            "description": item.get("description", ""),
            "app_icp": item.get("icp", ""),
        }
    else:
        asset = {
            "type": "service",
            "url": item.get("url", ""),
            "domain": item.get("domain", ""),
            "ip": item.get("ip", ""),
            "port": int(item.get("port") or 0),
            "service_name": item.get("service", ""),
            "page_title": item.get("title", ""),
            "technologies": item.get("products", []),
            "favicon_mmh3": item.get("icon", ""),
        }
        if item.get("status") is not None:
            asset["status_code"] = int(item["status"])
    await upsert_asset({k: v for k, v in asset.items() if v not in ("", None, 0)})
    return item.get("ip", []) if kind == "subdomain" else []


@router.post("/sync")
async def sync(body: dict):
    try:
        async with asyncio.timeout(600):
            return await _sync(body)
    except TimeoutError as exc:
        raise HTTPException(504, "ScopeSentry sync exceeded 10 minutes; earlier imported pages were retained") from exc


async def _sync(body):
    dimension = body.get("dimension")
    if dimension not in ("project", "task") or not isinstance(body.get("targets"), list) or not body["targets"]:
        raise HTTPException(400, "dimension and targets are required")
    result = {
        "synced": {"subdomain": 0, "app": 0, "service": 0, "ip": 0},
        "companies": [],
        "warnings": [],
        "errors": [],
    }
    size = body.get("page_size", 100)
    if not isinstance(size, int) or size < 1 or size > 500:
        size = 100
    async with client() as c:
        for target in dict.fromkeys(body["targets"]):
            if dimension == "project" and body.get("create_company"):
                try:
                    from deadfall.db.companies import create_company, write_scope, reattribute

                    meta = await call(c, "get_project", {"id": target})
                    name = meta.get("name", "")
                    if name:
                        company = decoded(
                            await pool().fetchrow("SELECT * FROM companies WHERE name=$1 LIMIT 1", name)
                        ) or await create_company(name=name)
                        roots = meta.get("target", "").splitlines()
                        await write_scope(pool(), company["id"], roots)
                        result["companies"].append(name)
                except Exception as exc:
                    result["warnings"].append("project metadata: " + str(exc))
            for kind in body.get("asset_types") or ["subdomain", "service", "app"]:
                if kind not in ("subdomain", "service", "app"):
                    result["warnings"].append("unknown asset type: " + str(kind))
                    continue
                count = 0
                try:
                    for page in range(1, 5001):
                        data = await call(
                            c,
                            "list_assets",
                            {
                                "asset_type": "asset" if kind == "service" else kind,
                                "pageIndex": page,
                                "pageSize": size,
                                "filter": {dimension: [target]},
                            },
                        )
                        items = data.get("list", [])
                        for item in items[: 5000 - count]:
                            try:
                                ips = await ingest(kind, item)
                                if ips is None:
                                    continue
                                result["synced"][kind] += 1
                                for ip in ips:
                                    if not ip:
                                        continue
                                    await upsert_asset({"type": "ip", "ip": ip, "bound_domains": [item["host"]]})
                                    result["synced"]["ip"] += 1
                            except (ValueError, TypeError) as exc:
                                result["errors"].append(str(exc))
                        count += len(items)
                        if count >= 5000:
                            result["warnings"].append(f"{kind}({target}) hit the 5000-entry cap")
                            break
                        if len(items) < size:
                            break
                except Exception as exc:
                    result["errors"].append(f"{kind}({target}): {exc}")
    if result["companies"]:
        from deadfall.db.companies import reattribute

        await reattribute()
    return result
