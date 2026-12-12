from __future__ import annotations

import asyncio
import json
import os
import re
import time
from datetime import datetime, timezone
from urllib.parse import unquote, urlsplit

import httpx
from fastapi import APIRouter, Depends, HTTPException, Query, Request
from fastapi.encoders import jsonable_encoder
from fastapi.responses import PlainTextResponse, StreamingResponse

from deadfall.db.connection import pool
from deadfall.db.settings import get_setting, AGENT_TRAFFIC_BINDING_DEFAULT
from deadfall.server.auth import require_auth

router = APIRouter(prefix="/api", dependencies=[Depends(require_auth)])
public_router = APIRouter(prefix="/api")
DEFAULTS = {
    "noise_profile": "off",
    "traffic_capture": True,
    "agent_traffic_binding": AGENT_TRAFFIC_BINDING_DEFAULT,
    "noa_compaction": False,
    "llm_record": False,
    "web_search_enabled": False,
    "web_search_backend": "ddgs",
    "web_search_proxy": "",
    "global_proxy": "",
    "pacing_mode": "off",
    "pacing_base_ms": 0,
    "pacing_jitter_ms": 0,
    "pacing_increment_ms": 0,
    "pacing_max_ms": 0,
    "python_interpreter": "",
    "workers": 3,
    "wrapup_max_seconds": 180,
    "llm_role_profiles": {},
    "task_concurrency_enabled": False,
    "task_concurrency_limit": 5,
    "llm_pool_enabled": False,
    "llm_pool_bind_fallback": False,
    "constraints_inject_planner": True,
    "constraints_inject_worker": True,
    "skill_policy_mode": "shadow",
    "notify_enabled": True,
    "notify_public_base_url": "",
    "notify_digest_interval_min": 5,
    "notify_summary_max_runes": 120,
    "notify_assets_max_shown": 3,
}
KEYS = {key: key for key in DEFAULTS}
KEYS.update(
    {
        "notify_enabled": "notify.enabled",
        "notify_public_base_url": "notify.public_base_url",
        "notify_digest_interval_min": "notify.digest_interval_min",
        "notify_summary_max_runes": "notify.summary_max_runes",
        "notify_assets_max_shown": "notify.assets_max_shown",
    }
)


@public_router.get("/health")
async def health(request: Request):
    try:
        await require_auth(request)
    except HTTPException:
        return {"ok": True}
    from deadfall.server.release_notice import latest_release
    from deadfall.server.security_headers import build_identity

    return {"ok": True, "service": "deadfall", **build_identity(), **await latest_release()}


@public_router.get("/ready")
async def ready():
    from fastapi.responses import JSONResponse

    try:
        async with asyncio.timeout(5):
            val = await pool().fetchval("SELECT 1")
        if val != 1:
            return JSONResponse({"ready": False, "db": "error"}, status_code=503)
        return {"ready": True, "db": "ok"}
    except Exception as exc:
        return JSONResponse({"ready": False, "db": "error", "error": str(exc)[:200]}, status_code=503)


@router.get("/stats")
async def stats(request: Request, task: str = ""):
    tasks = await pool().fetch("SELECT status,count(*) AS count FROM tasks WHERE deleted_at IS NULL GROUP BY status")
    findings = await pool().fetch("SELECT severity,count(*) AS count FROM findings GROUP BY severity")
    from deadfall.server.task_dto import task_dto

    active = await pool().fetchrow(
        "SELECT * FROM tasks WHERE deleted_at IS NULL AND ($1::bigint IS NULL OR id=$1) ORDER BY id DESC LIMIT 1",
        int(task) if task else None,
    )
    return {
        "tasks": {r["status"]: r["count"] for r in tasks},
        "findings": {r["severity"]: r["count"] for r in findings},
        "assets": await pool().fetchval("SELECT count(*) FROM assets"),
        "engine_mode": "exploring"
        if request.app.state.engine.running_count
        else "paused"
        if active and active["paused"]
        else "idle",
        "llm_configured": bool(request.app.state.llm_pool._profiles),
        "roe_enabled": True,
        "findings_confirmed": await pool().fetchval(
            "SELECT count(*) FROM findings WHERE status IN ('confirmed','resolved','fixed')"
        ),
        "active_task": await task_dto(active) if active else None,
    }


def log_dto(r):
    return {
        "seq": r["id"],
        "db_id": r["id"],
        "ts": r["created_at"],
        "level": r["level"],
        "tag": r["tag"],
        "text": r["text"],
    }


@router.get("/logs")
async def logs(since: int = 0, limit: int = Query(500, ge=1, le=500)):
    rows = await pool().fetch("SELECT * FROM server_logs WHERE id>$1 ORDER BY id LIMIT $2", since, limit)
    return {"items": [log_dto(r) for r in rows], "cursor": rows[-1]["id"] if rows else since}


@router.get("/logs/history")
async def log_history(before: int = 0, limit: int = Query(200, ge=1, le=500)):
    rows = await pool().fetch(
        "SELECT * FROM server_logs WHERE ($1::bigint=0 OR id<$1) ORDER BY id DESC LIMIT $2", before, limit
    )
    return {"items": [log_dto(r) for r in reversed(rows)], "has_more": len(rows) == limit}


@router.get("/logs/stream")
async def log_stream(request: Request, since: int = 0):
    async def stream():
        cursor = since
        while not await request.is_disconnected():
            data = await logs(cursor, 500)
            for line in data["items"]:
                yield f"id: {line['seq']}\ndata: {json.dumps(jsonable_encoder(line))}\n\n"
            cursor = data["cursor"]
            yield ": keepalive\n\n"
            await asyncio.sleep(1)

    return StreamingResponse(stream(), media_type="text/event-stream")


@router.get("/settings")
async def settings():
    from deadfall.server.secrets import mask_proxy

    result = {key: await get_setting(KEYS[key], default) for key, default in DEFAULTS.items()}
    from deadfall.egress import current
    result["noise_profile"] = current().profile.name
    for key in ("global_proxy", "web_search_proxy"):
        result[key] = mask_proxy(result[key])
    result["brave_key_set"] = bool(await get_setting("brave_search_api_key", ""))
    result["tavily_key_set"] = bool(await get_setting("tavily_search_api_key", ""))
    result["keenable_key_set"] = bool(await get_setting("keenable_search_api_key", ""))
    return result


@router.get("/settings/noise")
async def noise_status():
    from deadfall.egress import status
    return status()


@router.put("/settings")
async def put_settings(body: dict, request: Request):
    from deadfall.server.secrets import restore_proxy

    updates = {
        k: v
        for k, v in body.items()
        if v is not None and k in {*DEFAULTS, "brave_search_api_key", "tavily_search_api_key", "keenable_search_api_key"}
    }
    if "noise_profile" in updates:
        from deadfall.egress import profile_name
        try:
            updates["noise_profile"] = profile_name(updates["noise_profile"])
        except ValueError as exc:
            raise HTTPException(400, str(exc)) from exc
    for key in ("global_proxy", "web_search_proxy"):
        if key in updates:
            try:
                updates[key] = restore_proxy(updates[key], await get_setting(key, ""))
            except ValueError as exc:
                raise HTTPException(400, str(exc)) from exc
    for key, value in updates.items():
        if key in ("notify_summary_max_runes", "notify_assets_max_shown"):
            maximum = 4000 if key == "notify_summary_max_runes" else 50
            if type(value) is not int or not 0 <= value <= maximum:
                raise HTTPException(400, f"{key} must be between 0 and {maximum}")
        if key == "skill_policy_mode" and value not in ("off", "shadow", "enforce"):
            raise HTTPException(400, "skill_policy_mode must be off, shadow, or enforce")
        if key in DEFAULTS and isinstance(DEFAULTS[key], bool) and not isinstance(value, bool):
            raise HTTPException(400, f"{key} must be boolean")
        if key in ("workers", "task_concurrency_limit", "notify_digest_interval_min") and (
            not isinstance(value, int) or isinstance(value, bool) or value < 1 or value > 1440
        ):
            raise HTTPException(400, f"invalid {key}")
        if (
            key in ("global_proxy", "web_search_proxy", "notify_public_base_url")
            and value
            and not str(value).startswith(("http://", "https://", "socks5://", "socks5h://"))
        ):
            raise HTTPException(400, f"invalid {key} URL")
        if key == "web_search_backend" and value not in ("ddgs", "deepseek", "brave", "brave-free", "tavily", "keenable"):
            raise HTTPException(400, "unsupported search backend")
    async with pool().acquire() as conn, conn.transaction():
        for key, value in updates.items():
            await conn.execute(
                "INSERT INTO settings(key,value) VALUES($1,$2) ON CONFLICT(key) DO UPDATE SET value=EXCLUDED.value",
                KEYS.get(key, key),
                json.dumps(value),
            )
    await request.app.state.llm_pool.reload_from_db()
    await request.app.state.engine.reload_limits()
    request.app.state.proxy.capture_enabled = await get_setting("traffic_capture", True)
    if "noise_profile" in updates:
        from deadfall.egress import set_profile
        set_profile(updates["noise_profile"])
    return await settings()


@router.patch("/settings")
async def patch_settings(body: dict, request: Request):
    if body.get("key") not in {*DEFAULTS, "brave_search_api_key", "tavily_search_api_key", "keenable_search_api_key"}:
        raise HTTPException(400, "unknown setting")
    return await put_settings({body["key"]: body.get("value")}, request)


@router.post("/settings/web-search/test")
async def test_search(body: dict):
    from deadfall.agent.web_search import search

    backend = body.get("web_search_backend") or body.get("backend") or await get_setting("web_search_backend", "ddgs")
    params = {
        **body,
        "query": body.get("query") or ("DeepSeek company official website" if backend == "deepseek" else "test"),
        "backend": backend, "count": 3,
        # The editor explicitly tests its current (possibly cleared) proxy.
        "proxy": body.get("web_search_proxy", body.get("proxy", "")),
    }
    try:
        async with asyncio.timeout(120 if backend == "deepseek" else 30):
            result = await search(params)
        count = len(result["results"])
        return {
            **result, "ok": count > 0, "count": count,
            **({"error": "search returned 0 results (possibly rate-limited or the proxy is unreachable)"} if not count else {}),
        }
    except (ValueError, httpx.HTTPError, TimeoutError) as exc:
        return {"ok": False, "backend": backend, "error": str(exc) or "search timed out"}


@router.get("/skill-gaps")
async def skill_gaps(limit: int = Query(50, ge=1, le=500)):
    rows = await pool().fetch(
        """SELECT su.skill,coalesce(su.agent_key,'') AS agent_key,coalesce(t.category_id,0) AS category_id,
        count(*) FILTER(WHERE NOT su.found) AS misses,count(*) FILTER(WHERE su.found) AS hits,extract(epoch FROM max(su.ts))::bigint AS last_seen
        FROM skill_usage su LEFT JOIN tasks t ON t.id=su.task_id GROUP BY 1,2,3 HAVING count(*) FILTER(WHERE NOT su.found)>0 ORDER BY misses DESC,6 DESC,1 LIMIT $1""",
        limit,
    )
    return {"gaps": [dict(r) for r in rows], "count": len(rows)}


@router.get("/tasks/{ident}/outcome")
async def task_outcome(ident: int):
    from deadfall.db.task_outcome import outcome

    data = await outcome(ident)
    if data is None:
        raise HTTPException(404, "task not found")
    return data


@router.get("/tasks/{ident}/lessons")
async def lessons(ident: int):
    from deadfall.db.lessons import for_task, render

    try:
        rows = await for_task(ident)
    except ValueError as exc:
        raise HTTPException(404, str(exc))
    mode = os.getenv("DEADFALL_RSI_LESSONS", "off").lower()
    return {
        "mode": mode if mode in ("shadow", "inject") else "off",
        "lessons": rows,
        "block": render(rows),
        "count": len(rows),
    }


@router.post("/tasks/{ident}/lessons/extract")
async def extract_lessons(ident: int):
    from deadfall.db.lessons import extract

    try:
        return {"extracted": await extract(ident)}
    except ValueError as exc:
        raise HTTPException(404, str(exc))


@router.get("/tokens/daily")
async def daily(days: int = Query(30, ge=1, le=3660)):
    from deadfall.llmrec.recorder import daily_token_usage

    return await daily_token_usage(days)


@router.get("/tokens/conversations")
async def conversation_tokens():
    return [
        dict(r)
        for r in await pool().fetch("""SELECT c.id,c.title,c.llm_profile_id,c.created_at,
        sum(a.input_tokens) AS input_tokens,sum(a.output_tokens) AS output_tokens,sum(a.cache_read_tokens) AS cache_read_tokens,sum(a.cache_write_tokens) AS cache_write_tokens
        FROM conversations c JOIN conversation_activities a ON a.conversation_id=c.id WHERE a.kind='result' GROUP BY c.id ORDER BY c.id""")
    ]


@router.get("/tokens/usage")
async def usage(days: int = Query(365, ge=1, le=3660)):
    from datetime import timedelta
    from deadfall.db.usage_views import archived_buckets, merge, TOKEN_FIELDS, priced_input

    fields = "count(*) AS calls,count(DISTINCT task_id) AS tasks,coalesce(sum(input_tokens),0) AS input_tokens,coalesce(sum(output_tokens),0) AS output_tokens,coalesce(sum(cache_read),0) AS cache_read_tokens,coalesce(sum(cache_write),0) AS cache_write_tokens"
    pricing = "coalesce(sum(greatest(0,input_tokens-cache_read-CASE WHEN usage_semantics='normalized_v1' THEN cache_write ELSE 0 END)),0) AS priced_input_tokens"
    profiles = await pool().fetch(f"SELECT profile_name,{fields},{pricing} FROM llm_usage GROUP BY 1 ORDER BY 1")
    daily = await pool().fetch(
        f"SELECT profile_name,to_char(ts AT TIME ZONE 'UTC','YYYY-MM-DD') AS date,{fields} FROM llm_usage WHERE ts>now()-$1::int*interval '1 day' GROUP BY 1,2 ORDER BY 2",
        days,
    )
    cold_profiles = await archived_buckets("token_profiles")
    for row in cold_profiles:
        row["priced_input_tokens"] = priced_input(row)
    profiles = merge(profiles, cold_profiles, ("profile_name",),
                     (*TOKEN_FIELDS, "calls", "tasks", "priced_input_tokens"))
    daily = merge(
        daily, await archived_buckets("token_daily"), ("profile_name", "date"), (*TOKEN_FIELDS, "calls", "tasks")
    )
    price_rows = await pool().fetch(
        "SELECT name,price_input_per_m,price_output_per_m,price_cache_read_per_m,price_cache_write_per_m FROM llm_profiles"
    )
    prices = {
        r["name"]: [
            float(r[k] or 0)
            for k in ("price_input_per_m", "price_output_per_m", "price_cache_read_per_m", "price_cache_write_per_m")
        ]
        for r in price_rows
    }
    for row in profiles:
        price = prices.get(row["profile_name"], [])
        if any(price):
            tokens = [
                row["priced_input_tokens"],
                row["output_tokens"],
                row["cache_read_tokens"],
                row["cache_write_tokens"],
            ]
            row["cost_eur"] = sum(p * n for p, n in zip(price, tokens)) / 1_000_000
    cutoff = (datetime.now(timezone.utc) - timedelta(days=days)).date().isoformat()
    return {
        "by_profile": sorted(profiles, key=lambda r: (-(r["input_tokens"] + r["output_tokens"]), r["profile_name"])),
        "daily": sorted([r for r in daily if r["date"] >= cutoff], key=lambda r: (r["date"], r["profile_name"])),
    }


def command_filter(task, q):
    try:
        ident = int(task) if task else None
    except ValueError:
        ident = None
    return (
        "u.kind='tool_use' AND ($1::bigint IS NULL OR u.exploration_id=(SELECT exploration_id FROM tasks WHERE id=$1)) AND ($2='' OR u.tool ILIKE '%'||$2||'%' OR u.detail ILIKE '%'||$2||'%')",
        [ident, q],
    )


@router.get("/commands")
async def commands(task: str = "", q: str = "", page: int = Query(0, ge=0), size: int = Query(50, ge=1, le=500)):
    where, args = command_filter(task, q)
    count = await pool().fetchval(f"SELECT count(*) FROM activity u WHERE {where}", *args)
    rows = await pool().fetch(
        f"""SELECT u.id,u.exploration_id,coalesce(u.worker,'') AS worker,coalesce(u.tool,'') AS tool,
        coalesce(u.detail,'') AS command,coalesce(r.detail,'') AS output,coalesce(r.is_error,false) AS is_error,u.created_at
        FROM activity u LEFT JOIN LATERAL(SELECT detail,is_error FROM activity WHERE exploration_id=u.exploration_id AND tool_use_id=u.tool_use_id AND kind='tool_result' ORDER BY id DESC LIMIT 1) r ON true
        WHERE {where} ORDER BY u.id DESC LIMIT $3 OFFSET $4""",
        *args,
        size,
        page * size,
    )
    return {"commands": [dict(r) for r in rows], "total": count}


@router.get("/commands/stats")
async def command_stats(task: str = "", q: str = ""):
    where, args = command_filter(task, q)
    rows = await pool().fetch(
        f"""SELECT coalesce(nullif(u.tool,''),'-') AS tool,count(*) AS total,count(*) FILTER(WHERE coalesce(r.is_error,false)) AS errors
        FROM activity u LEFT JOIN LATERAL(SELECT is_error FROM activity WHERE exploration_id=u.exploration_id AND tool_use_id=u.tool_use_id AND kind='tool_result' ORDER BY id DESC LIMIT 1) r ON true
        WHERE {where} GROUP BY 1 ORDER BY total DESC,tool""",
        *args,
    )
    return {"stats": [dict(r) for r in rows]}


@router.get("/llm/records")
async def llm_records(
    model: str = "", session: str = "", task: str = "", page: int = Query(0, ge=0), size: int = Query(50, ge=1, le=500)
):
    where = "($1='' OR model=$1) AND ($2='' OR session_id=$2) AND ($3='' OR task_id=$3)"
    total = await pool().fetchval(f"SELECT count(*) FROM llm_records WHERE {where}", model, session, task)
    rows = await pool().fetch(
        f"SELECT id,ts,model,profile_name,session_id,task_id,worker,latency_ms,input_tokens,output_tokens,cache_read,cache_write,status,error FROM llm_records WHERE {where} ORDER BY id DESC LIMIT $4 OFFSET $5",
        model,
        session,
        task,
        size,
        page * size,
    )
    return {"records": [dict(r) for r in rows], "total": total}


@router.delete("/llm/records")
async def delete_llm_records(task: str = Query(min_length=1)):
    result = await pool().execute("DELETE FROM llm_records WHERE task_id=$1", task)
    return {"deleted": int(result.split()[-1])}


@router.get("/llm/records/tasks")
async def llm_tasks():
    return {
        "tasks": [
            dict(r)
            for r in await pool().fetch(
                "SELECT task_id,count(*) AS count FROM llm_records WHERE coalesce(task_id,'')<>'' GROUP BY task_id ORDER BY max(id) DESC"
            )
        ]
    }


@router.get("/llm/records/by-model")
async def llm_models(task: str = Query(min_length=1)):
    return {
        "models": [
            dict(r)
            for r in await pool().fetch(
                "SELECT model,profile_name,count(*) AS calls,sum(input_tokens) AS input_tokens,sum(output_tokens) AS output_tokens,sum(cache_read) AS cache_read_tokens,sum(cache_write) AS cache_write_tokens FROM llm_usage WHERE task_id=$1 GROUP BY 1,2",
                task,
            )
        ]
    }


@router.get("/llm/records/{ident}")
async def llm_record(ident: int):
    row = await pool().fetchrow("SELECT * FROM llm_records WHERE id=$1", ident)
    if not row:
        raise HTTPException(404, "record not found")
    return dict(row)


@router.get("/audit")
async def audit(task: int | None = None):
    from dataclasses import asdict
    from deadfall.intercept.engine import get_interceptor

    interceptor = get_interceptor()
    entries = []
    for task_id, entry in interceptor.audit_entries:
        if task is None or task == task_id:
            entries.append({**asdict(entry), "ts": datetime.fromtimestamp(entry.ts, timezone.utc).isoformat()})
    totals = {"blocked": 0, "error": 0, "ok": 0}
    for task_id, counts in interceptor.attributions.items():
        if task is None or task == task_id:
            for key in totals:
                totals[key] += counts[key]
    return {"entries": entries, "attributions": totals}


@router.post("/gc")
async def gc():
    # The upstream asset store exposes the same no-op GC contract.
    return {"removed": 0}


@router.get("/report", response_class=PlainTextResponse)
async def report(task: int | None = None, include_dismissed: bool = False):
    if task is None:
        task = await pool().fetchval("SELECT id FROM tasks WHERE deleted_at IS NULL ORDER BY id DESC LIMIT 1")
    if task is None:
        raise HTTPException(404, "task not found")
    from deadfall.report.generator import generate_task_report, render_task_report_markdown

    try:
        data = await generate_task_report(task, include_dismissed=include_dismissed)
    except ValueError:
        raise HTTPException(404, "task not found")
    return PlainTextResponse(render_task_report_markdown(data), media_type="text/markdown")


_PROXY_SCHEMES = frozenset({"http", "https", "socks5", "socks5h"})


def _validate_proxy_url(url: str) -> str:
    if not isinstance(url, str):
        raise ValueError("proxy URL must be a string")
    cleaned = url.strip()
    if not cleaned:
        raise ValueError("proxy URL is required")
    if any(ord(ch) < 32 or ch.isspace() for ch in cleaned):
        raise ValueError("proxy URL cannot contain whitespace or control characters")
    parsed = urlsplit(cleaned)
    if parsed.scheme.lower() not in _PROXY_SCHEMES or not parsed.hostname:
        raise ValueError("proxy URL must use http://, https://, socks5://, or socks5h:// with a hostname")
    try:
        _ = parsed.port
    except ValueError as exc:
        raise ValueError("invalid proxy URL port") from exc
    return cleaned


def _mask_pool_row(row) -> dict:
    from deadfall.db.records import decoded
    from deadfall.server.secrets import mask_proxy

    data = dict(row) if isinstance(row, dict) else (decoded(row) or {})
    data["url"] = mask_proxy(data.get("url", ""))
    return data


def _sanitize_proxy_error(exc: Exception, proxy_url: str = "") -> str:
    text = str(exc) or type(exc).__name__
    text = re.sub(r"://[^/@\s]+@", "://***@", text)
    if proxy_url:
        parsed = urlsplit(proxy_url)
        for secret in (parsed.password, parsed.username):
            if secret:
                for variant in (secret, unquote(secret)):
                    if variant:
                        text = text.replace(variant, "***")
    return text[:500]


async def _reload_llm_pool(request: Request) -> None:
    llm_pool = getattr(getattr(request, "app", None), "state", None)
    pool_obj = getattr(llm_pool, "llm_pool", None)
    if pool_obj is not None:
        await pool_obj.reload_from_db()


@router.get("/proxies")
async def list_proxies():
    rows = await pool().fetch("SELECT * FROM proxy_pool ORDER BY is_active DESC, id ASC")
    return {"proxies": [_mask_pool_row(r) for r in rows]}


@router.post("/proxies", status_code=201)
async def create_proxy(body: dict, request: Request):
    from asyncpg import UniqueViolationError
    from deadfall.db.records import insert

    name = str(body.get("name") or "").strip()
    if not name or len(name) > 200:
        raise HTTPException(400, "name is required and must be at most 200 characters")
    try:
        url = _validate_proxy_url(body.get("url", ""))
    except ValueError as exc:
        raise HTTPException(400, str(exc)) from exc
    note = str(body.get("note") or "").strip()
    enabled = body.get("enabled", True)
    if not isinstance(enabled, bool):
        raise HTTPException(400, "enabled must be boolean")
    activate = body.get("activate", False)
    if not isinstance(activate, bool):
        raise HTTPException(400, "activate must be boolean")
    if activate and not enabled:
        raise HTTPException(400, "cannot activate a disabled proxy")

    try:
        async with pool().acquire() as conn, conn.transaction():
            if activate:
                await conn.execute("UPDATE proxy_pool SET is_active = FALSE, updated_at = now() WHERE is_active = TRUE")
            row = await insert(
                "proxy_pool",
                {
                    "name": name,
                    "url": url,
                    "note": note,
                    "enabled": enabled,
                    "is_active": activate,
                },
                connection=conn,
            )
            if activate:
                await conn.execute(
                    "INSERT INTO settings(key,value) VALUES('global_proxy',$1) "
                    "ON CONFLICT(key) DO UPDATE SET value=EXCLUDED.value",
                    json.dumps(url),
                )
    except UniqueViolationError as exc:
        raise HTTPException(409, "proxy name already exists") from exc

    if activate:
        await _reload_llm_pool(request)
    return _mask_pool_row(row)


@router.post("/proxies/test")
async def test_proxy(body: dict):
    from deadfall.db.records import get
    from deadfall.server.secrets import MASK, mask_proxy, masked, restore_proxy

    pid = body.get("id")
    saved_row = None
    if pid is not None:
        if isinstance(pid, bool):
            raise HTTPException(400, "invalid proxy id")
        try:
            pid = int(pid)
        except (TypeError, ValueError) as exc:
            raise HTTPException(400, "invalid proxy id") from exc
        saved_row = await get("proxy_pool", pid)
        if not saved_row:
            raise HTTPException(404, "proxy not found")

    raw_url = (body.get("url") or "").strip() if isinstance(body.get("url"), str) else ""
    if saved_row is not None:
        if not raw_url:
            proxy_url = saved_row["url"]
        elif masked(raw_url) or MASK in raw_url:
            proxy_url = restore_proxy(raw_url, saved_row["url"])
        else:
            try:
                proxy_url = _validate_proxy_url(raw_url)
            except ValueError as exc:
                raise HTTPException(400, str(exc)) from exc
    else:
        if not raw_url:
            raise HTTPException(400, "proxy url or id is required")
        candidate = raw_url
        if masked(raw_url) or MASK in raw_url:
            saved_global = await get_setting("global_proxy", "")
            candidate = restore_proxy(raw_url, saved_global)
        try:
            proxy_url = _validate_proxy_url(candidate)
        except ValueError as exc:
            raise HTTPException(400, str(exc)) from exc

    target_url = str(body.get("target_url") or "https://example.com").strip()
    parsed_target = urlsplit(target_url)
    if parsed_target.scheme.lower() not in ("http", "https") or not parsed_target.hostname:
        raise HTTPException(400, "target_url must be an http(s) URL")

    start = time.monotonic()
    ok = False
    status_code = 0
    error = ""
    try:
        async with httpx.AsyncClient(proxy=proxy_url, timeout=10, trust_env=False) as client:
            resp = await client.head(target_url, follow_redirects=False)
            status_code = resp.status_code
            ok = True
    except Exception as exc:
        error = _sanitize_proxy_error(exc, proxy_url)
    latency_ms = int((time.monotonic() - start) * 1000)

    if pid is not None:
        await pool().execute(
            "UPDATE proxy_pool SET last_test_ok = $2, last_test_ms = $3, last_test_error = $4, "
            "last_tested_at = now(), updated_at = now() WHERE id = $1",
            pid,
            ok,
            latency_ms,
            error,
        )

    return {
        "ok": ok,
        "status_code": status_code,
        "latency_ms": latency_ms,
        "error": error,
        "url": mask_proxy(proxy_url),
        "tested_at": datetime.now(timezone.utc).isoformat(),
    }


@router.put("/proxies/{pid}")
@router.patch("/proxies/{pid}")
async def update_proxy(pid: int, body: dict, request: Request):
    from asyncpg import UniqueViolationError
    from deadfall.db.records import get, update
    from deadfall.server.secrets import restore_proxy

    current = await get("proxy_pool", pid)
    if not current:
        raise HTTPException(404, "proxy not found")

    changes: dict = {}
    if "name" in body:
        name = str(body["name"] or "").strip()
        if not name or len(name) > 200:
            raise HTTPException(400, "name is required and must be at most 200 characters")
        changes["name"] = name
    if "url" in body:
        raw_url = str(body["url"] or "").strip()
        restored = restore_proxy(raw_url, current["url"])
        try:
            changes["url"] = _validate_proxy_url(restored)
        except ValueError as exc:
            raise HTTPException(400, str(exc)) from exc
    if "note" in body:
        changes["note"] = str(body["note"] or "").strip()
    if "enabled" in body:
        if not isinstance(body["enabled"], bool):
            raise HTTPException(400, "enabled must be boolean")
        changes["enabled"] = body["enabled"]
        if not body["enabled"] and current["is_active"]:
            changes["is_active"] = False

    try:
        async with pool().acquire() as conn, conn.transaction():
            updated = await update("proxy_pool", pid, changes, connection=conn)
            if current["is_active"]:
                if changes.get("is_active") is False:
                    await conn.execute(
                        "INSERT INTO settings(key,value) VALUES('global_proxy',$1) "
                        "ON CONFLICT(key) DO UPDATE SET value=EXCLUDED.value",
                        json.dumps(""),
                    )
                elif "url" in changes:
                    await conn.execute(
                        "INSERT INTO settings(key,value) VALUES('global_proxy',$1) "
                        "ON CONFLICT(key) DO UPDATE SET value=EXCLUDED.value",
                        json.dumps(changes["url"]),
                    )
    except UniqueViolationError as exc:
        raise HTTPException(409, "proxy name already exists") from exc

    if current["is_active"] and ("url" in changes or changes.get("is_active") is False):
        await _reload_llm_pool(request)
    masked_row = _mask_pool_row(updated)
    return {"ok": True, "proxy": masked_row, **masked_row}


@router.delete("/proxies/{pid}")
async def delete_proxy(pid: int, request: Request):
    was_active = False
    async with pool().acquire() as conn, conn.transaction():
        row = await conn.fetchrow("SELECT id, is_active FROM proxy_pool WHERE id = $1 FOR UPDATE", pid)
        if not row:
            raise HTTPException(404, "proxy not found")
        was_active = bool(row["is_active"])
        await conn.execute("DELETE FROM proxy_pool WHERE id = $1", pid)
        if was_active:
            await conn.execute(
                "INSERT INTO settings(key,value) VALUES('global_proxy',$1) "
                "ON CONFLICT(key) DO UPDATE SET value=EXCLUDED.value",
                json.dumps(""),
            )
    if was_active:
        await _reload_llm_pool(request)
    return {"deleted": pid}


@router.post("/proxies/{pid}/activate")
async def activate_proxy(pid: int, request: Request):
    async with pool().acquire() as conn, conn.transaction():
        row = await conn.fetchrow("SELECT * FROM proxy_pool WHERE id = $1 FOR UPDATE", pid)
        if not row:
            raise HTTPException(404, "proxy not found")
        if not row["enabled"]:
            raise HTTPException(400, "cannot activate a disabled proxy")
        await conn.execute("UPDATE proxy_pool SET is_active = FALSE, updated_at = now() WHERE is_active = TRUE")
        updated = await conn.fetchrow(
            "UPDATE proxy_pool SET is_active = TRUE, updated_at = now() WHERE id = $1 RETURNING *",
            pid,
        )
        await conn.execute(
            "INSERT INTO settings(key,value) VALUES('global_proxy',$1) "
            "ON CONFLICT(key) DO UPDATE SET value=EXCLUDED.value",
            json.dumps(row["url"]),
        )
    await _reload_llm_pool(request)
    masked_row = _mask_pool_row(updated)
    return {"ok": True, "proxy": masked_row, **masked_row}
