from __future__ import annotations

import asyncio
import math
import time

import httpx
from fastapi import APIRouter, Depends, HTTPException, Request

from deadfall.db.connection import pool
from deadfall.db.records import columns, decoded, get, insert, update
from deadfall.db.settings import get_setting, set_setting
from deadfall.llmpool.pool import LLMProfile, LLMPool, ProviderKind
from deadfall.llmpool.provider import ollama_base_url, validate_user_agent
from deadfall.llmpool.retry import RetryPolicy
from deadfall.server.auth import require_auth
from deadfall.server.secrets import mask_proxy, restore_proxy, masked

router = APIRouter(prefix="/api/llm", tags=["llm"], dependencies=[Depends(require_auth)])
DEFAULT_RETRY = {
    name: {"attempts": attempts, "interval_ms": 0}
    for name, attempts in [("connect", 3), ("empty", 3), ("stream", 3), ("breaker", 5), ("intent", 3)]
}


def profile_dto(row):
    result = decoded(row)
    key = result.pop("api_key", "") or ""
    result["id"] = str(result["id"])
    result["proxy"] = mask_proxy(result.get("proxy", ""))
    result["api_key_hint"] = result.get("api_key_hint") or ("***" + key[-4:] if key else "")
    result["retry"] = {
        group: {field: result.pop(f"retry_{group}_{field}") for field in ("attempts", "interval_ms")}
        for group in ("connect", "empty", "stream")
    }
    return result


def endpoint(format, url):
    format = (format or "anthropic").strip()
    url = (url or "").strip()
    if format == "ollama":
        return format, ollama_base_url(url)
    url = (
        (
            url
            or {
                "openai": "https://api.openai.com/v1",
                "openai-responses": "https://api.openai.com/v1",
                "anthropic": "https://api.anthropic.com",
            }.get(format, "")
        )
        .strip()
        .rstrip("/")
    )
    for suffix in ("/chat/completions", "/responses", "/v1/messages"):
        if url.endswith(suffix):
            url = url[: -len(suffix)]
    if format == "anthropic" and url.endswith("/v1"):
        url = url[:-3]
    return format, url


async def resolve_form(body):
    result = dict(body)
    if masked(result.get("api_key")):
        result["api_key"] = ""
    elif "api_key" in result:
        result["api_key"] = (result["api_key"] or "").strip()
    profile_id = result.pop("profile_id", None)
    saved = (
        await get("llm_profiles", int(profile_id))
        if profile_id
        else decoded(await pool().fetchrow("SELECT * FROM llm_profiles WHERE is_default"))
    )
    result["format"] = result.pop("provider", result.get("format") or (saved or {}).get("format", "openai"))
    if saved:
        if "proxy" in result:
            result["proxy"] = restore_proxy(result["proxy"], saved.get("proxy"))
        for key in (
            "base_url", "model", "streaming", "proxy", "max_tokens_field",
            "reasoning_effort", "thinking_type", "session_header_key",
            "user_agent", "max_tokens", "cache_affinity", "cache_affinity_header",
            "cache_ttl", "auth_mode", "aws_region",
        ):
            if key not in result:
                result[key] = saved.get(key)
        if not result.get("api_key") and endpoint(result["format"], result.get("base_url")) == endpoint(
            saved["format"], saved["base_url"]
        ):
            result["api_key"] = saved["api_key"]
    for key in ("api_key", "base_url", "model", "proxy", "session_header_key", "cache_affinity_header", "aws_region"):
        if key in result:
            result[key] = (result[key] or "").strip()
    result["user_agent"] = validate_user_agent(result.get("user_agent"))
    if result["format"] in ("bedrock", "bedrock-openai") and not result.get("base_url"):
        raise ValueError("Bedrock gateway profiles require an explicit base_url")
    if result["format"] != "ollama" and not result.get("api_key"):
        raise ValueError("no API Key provided; saved keys are only sent to their saved endpoint")
    return result


@router.get("")
async def get_llm():
    row = await pool().fetchrow("SELECT * FROM llm_profiles WHERE is_default")
    if not row:
        return {"configured": False, "key_set": False, "provider": "", "model": "", "base_url": ""}
    result = profile_dto(row)
    result.update(configured=True, key_set=bool(row["api_key"]), provider=row["format"])
    return result


async def save(body, request):
    data = dict(body)
    ident = int(data.pop("id", 0) or 0)
    current = await get("llm_profiles", ident) if ident else None
    if ident and current is None:
        raise HTTPException(404, "profile not found")
    if "provider" in data:
        data["format"] = data.pop("provider")
    retry = data.pop("retry", {})
    for group, rule in retry.items():
        if group not in ("connect", "empty", "stream"):
            raise HTTPException(400, "invalid retry group")
        for field in ("attempts", "interval_ms"):
            if field in rule:
                data[f"retry_{group}_{field}"] = int(rule[field])
    data.pop("api_key_hint", None)
    try:
        if "user_agent" in data:
            data["user_agent"] = validate_user_agent(data["user_agent"])
        for key in ("api_key", "base_url", "model", "name", "proxy", "session_header_key", "cache_affinity_header", "aws_region"):
            if key in data:
                data[key] = (data[key] or "").strip()
        from deadfall.llmpool.cache import CACHE_AFFINITY_MODES, CACHE_TTL_VALUES

        if "cache_affinity" in data:
            val = str(data["cache_affinity"] or "off").strip().lower()
            if val not in CACHE_AFFINITY_MODES:
                raise ValueError("cache_affinity must be one of: " + ", ".join(CACHE_AFFINITY_MODES))
            data["cache_affinity"] = val
        if "cache_ttl" in data:
            val = str(data["cache_ttl"] or "").strip().lower()
            if val not in CACHE_TTL_VALUES:
                raise ValueError("cache_ttl must be '', '5m', or '1h'")
            data["cache_ttl"] = val
        if "auth_mode" in data:
            val = str(data["auth_mode"] or "").strip().lower()
            if val not in ("", "bearer", "x-api-key"):
                raise ValueError("auth_mode must be '', 'bearer', or 'x-api-key'")
            data["auth_mode"] = val
        for price_key in ("price_input_per_m", "price_output_per_m", "price_cache_read_per_m", "price_cache_write_per_m"):
            if price_key in data:
                raw_price = data[price_key]
                if raw_price is None or (isinstance(raw_price, str) and not raw_price.strip()):
                    data[price_key] = None
                elif isinstance(raw_price, bool):
                    raise ValueError(f"{price_key} must be a non-negative number or null")
                else:
                    parsed = float(raw_price)
                    if not (math.isfinite(parsed) and parsed >= 0):
                        raise ValueError(f"{price_key} must be a non-negative number")
                    data[price_key] = parsed
    except (ValueError, TypeError, AttributeError) as exc:
        raise HTTPException(400, str(exc)) from exc
    preset = str(data.pop("preset", "") or "").strip().lower()
    for key in ("created_at", "updated_at"):
        data.pop(key, None)
    if set(data) - (await columns("llm_profiles")).keys():
        raise HTTPException(400, "unsupported profile fields")
    if "proxy" in data:
        data["proxy"] = restore_proxy(data["proxy"], (current or {}).get("proxy"))
    if masked(data.get("api_key")):
        data["api_key"] = ""
    if current and not data.get("api_key"):
        proposed = {**current, **data}
        if endpoint(proposed["format"], proposed.get("base_url")) != endpoint(current["format"], current.get("base_url")):
            if proposed["format"] != "ollama":
                raise HTTPException(400, "endpoint changed; provide an explicit API key")
            data["api_key"] = ""
        else:
            data.pop("api_key", None)
    combined = {**(current or {}), **data}
    if (
        combined.get("format") not in {p.value for p in ProviderKind}
        or not combined.get("model")
        or not combined.get("name")
    ):
        raise HTTPException(400, "name, model and supported format required")
    if (combined.get("format") in ("bedrock", "bedrock-openai") or preset == "custom") and not (combined.get("base_url") or "").strip():
        raise HTTPException(400, "base_url is required for custom OpenAI-compatible and Bedrock gateway profiles")
    if combined.get("format") == "bedrock" and not combined.get("auth_mode"):
        data["auth_mode"] = "bearer"
    data["max_tokens"] = max(0, int(combined.get("max_tokens", 0)))
    if combined["format"] != "openai" or combined.get("max_tokens_field") != "max_completion_tokens":
        data["max_tokens_field"] = ""
    data.setdefault("streaming", True)
    if data.get("api_key"):
        data["api_key_hint"] = "***" + data["api_key"][-4:]
    async with pool().acquire() as conn, conn.transaction():
        if data.get("is_default"):
            await conn.execute("UPDATE llm_profiles SET is_default=false WHERE is_default")
        row = (
            await update("llm_profiles", ident, data, connection=conn)
            if ident
            else await insert("llm_profiles", data, connection=conn)
        )
        provider_fields = (
            "format", "model", "api_key", "base_url", "proxy", "streaming",
            "max_tokens_field", "reasoning_effort", "thinking_type",
            "session_header_key", "user_agent", "cache_affinity",
            "cache_affinity_header", "cache_ttl", "auth_mode", "aws_region",
        )
        if current and any(current.get(key) != row[key] for key in provider_fields):
            await conn.execute("DELETE FROM llm_profile_health WHERE profile_id=$1", ident)
    await request.app.state.llm_pool.reload_from_db()
    return {"id": row["id"]}


@router.post("")
async def set_llm(body: dict, request: Request):
    active = await pool().fetchrow("SELECT * FROM llm_profiles WHERE is_default")
    data = {
        **body,
        "id": active["id"] if active else 0,
        "name": active["name"] if active else "Default",
        "is_default": True,
    }
    await save(data, request)
    return await get_llm()


@router.get("/profiles")
async def list_profiles():
    return {"profiles": [profile_dto(r) for r in await pool().fetch("SELECT * FROM llm_profiles ORDER BY id")]}


@router.post("/profiles")
async def save_profile(body: dict, request: Request):
    return await save(body, request)


@router.post("/profiles/active")
async def activate_profile(body: dict, request: Request):
    ident = int(body.get("id", 0))
    if not await get("llm_profiles", ident):
        raise HTTPException(404, "profile not found")
    async with pool().acquire() as conn, conn.transaction():
        await conn.execute("UPDATE llm_profiles SET is_default=false WHERE is_default")
        await conn.execute("UPDATE llm_profiles SET is_default=true WHERE id=$1", ident)
    await request.app.state.llm_pool.reload_from_db()
    return {"ok": True}


@router.get("/profiles/{profile_id}")
async def get_profile(profile_id: int):
    row = await get("llm_profiles", profile_id)
    if not row:
        raise HTTPException(404, "profile not found")
    return profile_dto(row)


@router.patch("/profiles/{profile_id}")
async def update_profile(profile_id: int, body: dict, request: Request):
    await save({**body, "id": profile_id}, request)
    return await get_profile(profile_id)


@router.delete("/profiles/{profile_id}")
async def delete_profile(profile_id: int, request: Request):
    from deadfall.db.llm import delete_llm_profile

    try:
        deleted = await delete_llm_profile(profile_id)
    except (ValueError, TimeoutError) as exc:
        raise HTTPException(409, str(exc)) from exc
    if not deleted:
        raise HTTPException(404, "profile not found")
    await request.app.state.llm_pool.reload_from_db()
    return {"ok": True}


@router.get("/retry-policy")
async def retry_policy():
    return await get_setting("llm.retry_policy") or DEFAULT_RETRY


@router.post("/retry-policy")
async def save_retry(body: dict, request: Request):
    result = await retry_policy()
    for group, rule in body.items():
        if group not in DEFAULT_RETRY or not isinstance(rule, dict):
            raise HTTPException(400, "invalid retry policy")
        result[group] = {
            "attempts": max(-1, min(100, int(rule.get("attempts", 0)))),
            "interval_ms": max(0, int(rule.get("interval_ms", 0))),
        }
    await set_setting("llm.retry_policy", result)
    await request.app.state.llm_pool.reload_from_db()
    return result


@router.get("/pool")
async def pool_status(request: Request):
    return {
        "profiles": [
            {
                "profile_id": str(p.id),
                "name": p.name,
                "model": p.model,
                "format": p.kind.value,
                "active": p.is_default,
                "excluded": p.pool_exclude,
                "priority": p.priority,
                "state": p.breaker.state.value,
                "fails": p.breaker._consecutive_failures,
                "cooldown_secs": max(0, int(p.breaker._open_until - time.monotonic())),
            }
            for p in request.app.state.llm_pool._profiles
        ]
    }


@router.post("/pool/reset")
async def reset_pool(body: dict, request: Request):
    ident = int(body.get("id", 0))
    for profile in request.app.state.llm_pool._profiles:
        if not ident or profile.id == ident:
            profile.breaker.reset()
    await pool().execute("DELETE FROM llm_profile_health WHERE $1::bigint=0 OR profile_id=$1", ident)
    return await pool_status(request)


@router.post("/models")
async def models(body: dict):
    try:
        form = await resolve_form(body)
        fmt, base = endpoint(form["format"], form.get("base_url"))
        headers = {"Authorization": "Bearer " + form["api_key"]} if form.get("api_key") else {}
        candidates = [base + "/models"]
        if fmt == "anthropic" and form.get("auth_mode") != "bearer":
            headers = {"x-api-key": form["api_key"], "anthropic-version": "2023-06-01"}
            candidates = list(dict.fromkeys([base + "/v1/models", base + "/models"]))
        elif fmt == "bedrock":
            headers = {"Authorization": "Bearer " + form["api_key"], "anthropic-version": "2023-06-01"}
            candidates = list(dict.fromkeys([base + "/v1/models", base + "/models"]))
        if form.get("user_agent"):
            headers["User-Agent"] = form["user_agent"]
        async with asyncio.timeout(30), httpx.AsyncClient(proxy=form.get("proxy") or None, timeout=30, trust_env=False) as client:
            for index, candidate in enumerate(candidates):
                response = await client.get(candidate, headers=headers)
                if response.status_code in (404, 405) and index + 1 < len(candidates):
                    continue
                response.raise_for_status()
                names = [r["id"] for r in response.json().get("data", []) if r.get("id")]
                break
        return {"ok": True, "models": names}
    except (ValueError, httpx.HTTPError, TimeoutError) as exc:
        return {"ok": False, "error": str(exc)}


@router.post("/test")
async def test_llm(body: dict):
    test_pool = LLMPool()
    started = time.monotonic()
    try:
        form = await resolve_form(body)
        test_pool.add(
            LLMProfile(
                name="test",
                kind=ProviderKind(form["format"]),
                model=form["model"],
                api_key=form.get("api_key", ""),
                base_url=endpoint(form["format"], form.get("base_url"))[1],
                proxy=form.get("proxy", ""),
                streaming=form.get("streaming", True),
                max_tokens_field=form.get("max_tokens_field", ""),
                reasoning_effort=form.get("reasoning_effort", ""),
                thinking_type=form.get("thinking_type", ""),
                session_header_key=form.get("session_header_key", ""),
                user_agent=form.get("user_agent", ""),
                cache_affinity=form.get("cache_affinity", "off"),
                cache_affinity_header=form.get("cache_affinity_header", ""),
                cache_ttl=form.get("cache_ttl", ""),
                auth_mode=form.get("auth_mode", ""),
                aws_region=form.get("aws_region", ""),
                retry_policy=RetryPolicy(retry_connect=1, retry_empty=1, retry_stream=1),
            )
        )
        async with asyncio.timeout(30):
            chunks = [c async for c in test_pool.complete(
                [{"role": "user", "content": "Reply with OK."}], max_tokens=64)]
        if any(getattr(c, "tool_name", None) or getattr(c, "tool_use_id", None) for c in chunks):
            return {"ok": False, "error": "provider returned a tool call instead of text during connection test"}
        text = "".join(c.delta_text for c in chunks)
        return {
            "ok": bool(text.strip()),
            "response": text,
            "reply": text,
            "model": form["model"],
            "latency_ms": round((time.monotonic() - started) * 1000),
        }
    except Exception as exc:
        return {"ok": False, "error": str(exc)}
    finally:
        await test_pool.close()


@router.get("/context/summary")
async def llm_context_summary(task_id: str | None = None, hours: int = 24):
    from deadfall.llmrec.context_telemetry import context_summary

    return await context_summary(task_id=task_id, hours=hours)


@router.post("/profiles/affinity-preview")
async def affinity_preview(body: dict):
    from deadfall.llmpool.cache import CACHE_AFFINITY_MODES, affinity_headers

    mode = str(body.get("cache_affinity") or "off").strip().lower()
    if mode not in CACHE_AFFINITY_MODES:
        raise HTTPException(400, "invalid cache_affinity mode")
    sample_ctx = type(
        "SampleCtx",
        (),
        {
            "session_id": str(body.get("session_id") or "exp1-worker-1"),
            "task_id": int(body.get("task_id") or 1),
        },
    )()
    headers = affinity_headers(
        {
            "cache_affinity": mode,
            "cache_affinity_header": body.get("cache_affinity_header", ""),
            "session_header_key": body.get("session_header_key", ""),
        },
        system=str(body.get("system") or "DEADFALL worker static prefix"),
        model=str(body.get("model") or "sample-model"),
        ctx=sample_ctx,
    )
    return {"mode": mode, "headers": headers}
