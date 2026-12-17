from __future__ import annotations

import asyncio
import logging
import time
from collections.abc import AsyncIterator
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from enum import Enum
from typing import Any

from deadfall.llmpool.health import BreakerState, CircuitBreaker
from deadfall.llmpool.provider import (
    AnthropicProvider,
    Chunk,
    LLMProvider,
    OpenAIProvider,
    ResponsesProvider,
    ollama_base_url,
)
from deadfall.llmpool.retry import (
    EmptyResponseError,
    RetryPolicy,
    authentication_error,
    content_policy_refusal,
    quota_exhausted,
    request_error,
    retry_category,
)

log = logging.getLogger("deadfall.llmpool.pool")


class RecoveryProbeInProgress(RuntimeError):
    pass


class ProviderKind(Enum):
    ANTHROPIC = "anthropic"
    OPENAI = "openai"
    RESPONSES = "openai-responses"
    OLLAMA = "ollama"
    BEDROCK = "bedrock"
    BEDROCK_OPENAI = "bedrock-openai"


@dataclass
class RateLimit:
    per_second: float = 0
    per_minute: float = 0
    _tokens: float = field(default=0.0, init=False, repr=False)
    _last: float = field(default=0.0, init=False, repr=False)

    async def acquire(self) -> None:
        if self.per_second <= 0 and self.per_minute <= 0:
            return
        now = time.monotonic()
        if self._last == 0.0:
            self._last = now
            self._tokens = 1.0
            return
        elapsed = now - self._last
        self._last = now
        rate = self.per_second if self.per_second > 0 else self.per_minute / 60.0
        self._tokens = min(self._tokens + elapsed * rate, rate)
        if self._tokens < 1.0:
            wait = (1.0 - self._tokens) / rate
            await asyncio.sleep(wait)
            self._tokens = 0.0
        else:
            self._tokens -= 1.0


@dataclass
class LLMProfile:
    name: str
    kind: ProviderKind
    model: str
    api_key: str = ""
    base_url: str = ""
    priority: int = 0
    rate_limit: RateLimit = field(default_factory=RateLimit)
    retry_policy: RetryPolicy = field(default_factory=RetryPolicy)
    breaker: CircuitBreaker = field(default_factory=CircuitBreaker)
    max_tokens: int = 4096
    temperature: float = 0.0
    id: int | None = None
    is_default: bool = False
    pool_exclude: bool = False
    proxy: str = ""
    streaming: bool = True
    max_tokens_field: str = ""
    reasoning_effort: str = ""
    thinking_type: str = ""
    session_header_key: str = ""
    user_agent: str = ""
    context_window_k: int = 0
    cache_affinity: str = "off"
    cache_affinity_header: str = ""
    cache_ttl: str = ""
    auth_mode: str = ""
    aws_region: str = ""

    @property
    def context_window(self):
        return min(1000, max(32, self.context_window_k or 200)) * 1000


def environment_profile():
    import os
    def setting(name):
        return os.getenv("DEADFALL_LLM_"+name, os.getenv("ARTEX_LLM_"+name,"" )).strip()
    anth, openai = os.getenv("ANTHROPIC_API_KEY", "").strip(), os.getenv("OPENAI_API_KEY", "").strip()
    kind = setting("PROVIDER").lower() or ("anthropic" if anth else "openai" if openai else "")
    if kind not in {member.value for member in ProviderKind}:
        return None
    key = "" if kind == "ollama" else anth if kind == "anthropic" else openai
    if kind != "ollama" and not key:
        return None
    defaults = {"openai":"gpt-4o", "openai-responses":"gpt-5", "anthropic":"claude-opus-4-8", "ollama":"llama3.2"}
    base = setting("BASE_URL")
    return LLMProfile(name="environment", kind=ProviderKind(kind), model=setting("MODEL") or defaults[kind],
                      api_key=key, base_url=ollama_base_url(base) if kind=="ollama" else base,
                      proxy=setting("PROXY"), streaming=setting("STREAM").lower() not in ("0","false","off"))


class LLMPool:
    def __init__(self) -> None:
        self._profiles: list[LLMProfile] = []
        self._providers: dict[str, LLMProvider] = {}
        self._retired_providers: list[LLMProvider] = []
        self._rotation: dict[int, int] = {}
        self._rotation_locks: dict[int, asyncio.Lock] = {}
        self._failure_streaks: dict[tuple[int, int], int] = {}

    def add(self, profile: LLMProfile) -> None:
        self._profiles.append(profile)
        self._profiles.sort(key=lambda p: (not p.is_default, -p.priority))

    async def reload_from_db(self) -> None:
        from deadfall.db.connection import pool

        rows = await pool().fetch("SELECT * FROM llm_profiles ORDER BY is_default DESC, priority DESC, id")
        from deadfall.db.settings import get_setting

        global_retry = await get_setting("llm.retry_policy") or {}
        global_proxy = await get_setting("global_proxy", "")
        health_rows = await pool().fetch("SELECT profile_id,fails,trips,open_until FROM llm_profile_health")
        health = {row["profile_id"]: row for row in health_rows}
        breaker_attempts = global_retry.get("breaker", {}).get("attempts", 5)
        breaker_threshold = 10**9 if breaker_attempts == -1 else max(1, breaker_attempts or 5)
        breaker_interval = max(0, global_retry.get("breaker", {}).get("interval_ms", 0) or 0) / 1000
        profiles = []
        for row in rows:
            policy = RetryPolicy()
            for group in ("connect", "empty", "stream"):
                attempts = row[f"retry_{group}_attempts"] or global_retry.get(group, {}).get("attempts", 0)
                interval = row[f"retry_{group}_interval_ms"] or global_retry.get(group, {}).get("interval_ms", 0)
                if attempts:
                    setattr(policy, f"retry_{group}", max(1, attempts))
                if interval:
                    setattr(policy, f"interval_{group}", interval / 1000)
            profile = LLMProfile(
                id=row["id"],
                name=row["name"],
                kind=ProviderKind(row["format"]),
                model=row["model"],
                api_key=row["api_key"] or "",
                base_url=row["base_url"] or "",
                priority=row["priority"],
                is_default=row["is_default"],
                pool_exclude=row["pool_exclude"],
                rate_limit=RateLimit(row["rate_per_second"], row["rate_per_minute"]),
                retry_policy=policy,
                max_tokens=row["max_tokens"],
                context_window_k=row["context_window_k"],
                user_agent=row.get("user_agent", "") or "",
                cache_affinity=row.get("cache_affinity", "off") or "off",
                cache_affinity_header=row.get("cache_affinity_header", "") or "",
                cache_ttl=row.get("cache_ttl", "") or "",
                auth_mode=row.get("auth_mode", "") or "",
                aws_region=row.get("aws_region", "") or "",
                **{
                    k: (row[k] or global_proxy) if k == "proxy" else row[k]
                    for k in (
                        "proxy", "streaming", "max_tokens_field",
                        "reasoning_effort", "thinking_type", "session_header_key",
                    )
                },
            )
            profile.breaker.threshold = breaker_threshold
            profile.breaker.fixed_cooldown_seconds = breaker_interval
            profiles.append(profile)
        if not any(self.usable(profile) for profile in profiles):
            fallback = environment_profile()
            if fallback:
                profiles.append(fallback)
        # Retain providers until shutdown so in-flight requests survive a config refresh.
        for profile in profiles:
            previous = next((p for p in self._profiles if p.id == profile.id), None)
            same_config = previous is not None and (
                previous.kind,
                previous.model,
                previous.api_key,
                previous.base_url,
                previous.proxy,
                previous.streaming,
                previous.max_tokens_field,
                previous.reasoning_effort,
                previous.thinking_type,
                previous.session_header_key,
                previous.user_agent,
                previous.cache_affinity,
                previous.cache_affinity_header,
                previous.cache_ttl,
                previous.auth_mode,
                previous.aws_region,
            ) == (
                profile.kind,
                profile.model,
                profile.api_key,
                profile.base_url,
                profile.proxy,
                profile.streaming,
                profile.max_tokens_field,
                profile.reasoning_effort,
                profile.thinking_type,
                profile.session_header_key,
                profile.user_agent,
                profile.cache_affinity,
                profile.cache_affinity_header,
                profile.cache_ttl,
                profile.auth_mode,
                profile.aws_region,
            )
            if same_config:
                profile.breaker = previous.breaker
                profile.breaker.threshold = breaker_threshold
                profile.breaker.fixed_cooldown_seconds = breaker_interval
                previous.rate_limit.per_second = profile.rate_limit.per_second
                previous.rate_limit.per_minute = profile.rate_limit.per_minute
                profile.rate_limit = previous.rate_limit
            elif previous:
                provider = self._providers.pop(previous.name, None)
                if provider:
                    self._retired_providers.append(provider)
                if profile.id in health:
                    await pool().execute("DELETE FROM llm_profile_health WHERE profile_id=$1", profile.id)
                    health.pop(profile.id)
            saved = health.get(profile.id) if not same_config else None
            if saved:
                profile.breaker._consecutive_failures = (
                    max(breaker_threshold, saved["fails"]) if saved["open_until"] else saved["fails"]
                )
                profile.breaker._trips = saved["trips"]
                if saved["open_until"]:
                    remaining = max(0.0, (saved["open_until"] - datetime.now(UTC)).total_seconds())
                    profile.breaker._open_until = time.monotonic() + remaining if remaining else 0.0
        active_names = {p.name for p in profiles}
        for name in list(self._providers):
            if name not in active_names:
                self._retired_providers.append(self._providers.pop(name))
        self._profiles = profiles

    async def _persist_health(self, profile: LLMProfile, error: Exception | None = None) -> None:
        if profile.id is None or not any(
            active.id == profile.id and active.breaker is profile.breaker for active in self._profiles
        ):
            return
        from deadfall.db.connection import pool

        try:
            db = pool()
        except RuntimeError:
            return  # Standalone provider fixtures do not have a database.
        try:
            if error is None:
                await db.execute("DELETE FROM llm_profile_health WHERE profile_id=$1", profile.id)
            else:
                remaining = max(0.0, profile.breaker._open_until - time.monotonic())
                deadline = datetime.now(UTC) + timedelta(seconds=remaining) if remaining else None
                await db.execute(
                    "INSERT INTO llm_profile_health(profile_id,fails,trips,open_until,last_error,last_at) "
                    "VALUES($1,$2,$3,$4,$5,now()) ON CONFLICT(profile_id) DO UPDATE SET "
                    "fails=$2,trips=$3,open_until=$4,last_error=$5,last_at=now()",
                    profile.id, profile.breaker._consecutive_failures, profile.breaker._trips,
                    deadline, str(error)[:1000],
                )
        except Exception:
            log.warning("could not persist LLM profile health for %s", profile.name, exc_info=True)

    def _get_provider(self, profile: LLMProfile) -> LLMProvider:
        if profile.name in self._providers:
            return self._providers[profile.name]
        options = {
            k: getattr(profile, k)
            for k in (
                "proxy",
                "streaming",
                "max_tokens_field",
                "reasoning_effort",
                "thinking_type",
                "session_header_key",
                "user_agent",
                "cache_affinity",
                "cache_affinity_header",
                "cache_ttl",
                "auth_mode",
                "aws_region",
            )
        }
        if profile.kind in (ProviderKind.ANTHROPIC, ProviderKind.BEDROCK):
            if profile.kind == ProviderKind.BEDROCK and not options.get("auth_mode"):
                options["auth_mode"] = "bearer"
            provider: LLMProvider = AnthropicProvider(
                api_key=profile.api_key,
                base_url=profile.base_url or None,
                **options,
            )
        else:
            cls = ResponsesProvider if profile.kind == ProviderKind.RESPONSES else OpenAIProvider
            provider = cls(
                api_key=profile.api_key or "ollama",
                base_url=(
                    ollama_base_url(profile.base_url)
                    if profile.kind == ProviderKind.OLLAMA
                    else profile.base_url or None
                ),
                **options,
            )
        self._providers[profile.name] = provider
        return provider

    @staticmethod
    def usable(profile):
        return bool(profile.model.strip() and (profile.kind == ProviderKind.OLLAMA or profile.api_key.strip()))

    def _select(self, preferred: str | None = None) -> LLMProfile:
        if preferred:
            for p in self._profiles:
                if preferred in (p.name, str(p.id)) and p.breaker.available and self.usable(p):
                    return p
        for p in self._profiles:
            if p.breaker.available and self.usable(p) and (p.is_default or not p.pool_exclude):
                return p
        raise RuntimeError("no available LLM profile configured")

    async def next_worker_profile(self, task_id: int) -> int | None:
        """Reserve one profile for a claimed worker intent, not for each model call."""
        from deadfall.db.task_context import task_chain_snapshot

        async with self._rotation_locks.setdefault(task_id, asyncio.Lock()):
            task, rows = await task_chain_snapshot(task_id)
            if not task or not task["llm_rotate"]:
                return None
            available = {p.id for p in self._profiles if p.breaker.available and self.usable(p)}
            ready = [r["profile_id"] for r in rows if r["status"] == "ready" and r["profile_id"] in available]
            if not ready:
                return None
            index = self._rotation.get(task_id, 0)
            self._rotation[task_id] = index + 1
            return ready[index % len(ready)]

    async def candidates(self, preferred=None, *, task_id=None, rotate=True, role=None):
        from deadfall.agent.run_context import current

        ctx = current.get()
        task_id = task_id or (ctx.task_id if ctx else None)
        resolved_role = str(role or (ctx.agent_key if ctx else "") or "").strip().lower()
        available = [p for p in self._profiles if p.breaker.available and self.usable(p)]
        global_chain = [p for p in available if p.is_default or not p.pool_exclude]
        bound = next((p for p in available if preferred in (p.name, str(p.id))), None) if preferred else None
        chain = ([bound] if bound else []) + [p for p in global_chain if p is not bound]
        if ctx is not None or task_id or resolved_role:
            from deadfall.db.settings import get_setting

            fallback = await get_setting("llm_pool_enabled", False)
            bind_fallback = await get_setting("llm_pool_bind_fallback", False)
            task_chain = []
            role_chain = []
            if task_id:
                from deadfall.db.task_context import task_chain_snapshot
                task, all_rows = await task_chain_snapshot(task_id)
                role_rows = [
                    r for r in all_rows if resolved_role and str(r.get("role") or "").strip().lower() == resolved_role
                ]
                rows = [r for r in all_rows if not str(r.get("role") or "").strip()]
                for r in role_rows:
                    if r.get("status", "ready") == "ready":
                        role_chain.extend(p for p in available if p.id == r["profile_id"])
                active = task["active_llm_profile_id"] if task else None
                active_entry = next(
                    (row for row in rows if row["profile_id"] == active and row["status"] == "ready"),
                    None,
                )
                if rows and active_entry is None and not preferred and not role_chain:
                    raise RuntimeError("all selected task LLM profiles are quota exhausted")
                for row in rows:
                    if row["status"] == "ready":
                        task_chain.extend(p for p in available if p.id == row["profile_id"])
                if rows and not preferred and not task_chain and not role_chain:
                    raise RuntimeError("all selected task LLM profiles are quota exhausted or unavailable")
                if task_chain and not preferred:
                    pin = ctx.llm_profile_pin if ctx and ctx.agent_key == "worker" else None
                    pinned = next((p for p in task_chain if p.id == pin), None) if pin else None
                    if pinned:
                        task_chain = [pinned] + [p for p in task_chain if p is not pinned]
                    elif active_entry:
                        eligible = {row["profile_id"] for row in rows if row["position"] >= active_entry["position"]}
                        task_chain = [p for p in task_chain if p.id in eligible]
            if not preferred and not role_chain and resolved_role:
                role_defaults = await get_setting("llm_role_profiles", {})
                if isinstance(role_defaults, dict):
                    role_target = role_defaults.get(resolved_role)
                    if role_target:
                        matched = next((p for p in available if str(role_target) in (p.name, str(p.id))), None)
                        if matched:
                            role_chain = [matched]
            if preferred:
                chain = ([bound] if bound else []) + (
                    [p for p in global_chain if p is not bound] if fallback and bind_fallback else []
                )
            elif role_chain:
                chain = role_chain + [p for p in task_chain if p not in role_chain]
            elif task_chain:
                chain = task_chain
            elif not fallback:
                chain = chain[:1]
        if not chain:
            raise RuntimeError("no available LLM profile configured for this task or agent")
        return chain

    async def _exhaust_task_profile(self, task_id, profile_id, revision, error):
        """Serialize failover and reject failures from an edited chain generation."""
        from deadfall.db.connection import pool

        async with pool().acquire() as conn, conn.transaction():
            task = await conn.fetchrow(
                "SELECT active_llm_profile_id,llm_chain_revision FROM tasks WHERE id=$1 FOR UPDATE", task_id
            )
            if not task or task["llm_chain_revision"] != revision:
                return
            entry = await conn.fetchrow(
                "SELECT position FROM task_llm_profiles WHERE task_id=$1 AND role='' AND profile_id=$2",
                task_id,
                profile_id,
            )
            if not entry or task["active_llm_profile_id"] is None:
                return
            await conn.execute(
                "UPDATE task_llm_profiles SET status='quota_exhausted',last_error=$3,exhausted_at=now() "
                "WHERE task_id=$1 AND role='' AND profile_id=$2",
                task_id,
                profile_id,
                str(error)[:1000],
            )
            if task["active_llm_profile_id"] != profile_id:
                return
            next_id = await conn.fetchval(
                "SELECT profile_id FROM task_llm_profiles WHERE task_id=$1 AND role='' AND position>$2 AND status='ready' "
                "ORDER BY position LIMIT 1",
                task_id,
                entry["position"],
            )
            await conn.execute(
                "UPDATE tasks SET active_llm_profile_id=$2,llm_profile_id=$2,llm_chain_revision=llm_chain_revision+1 "
                "WHERE id=$1",
                task_id,
                next_id,
            )

    async def complete(
        self,
        messages: list[dict[str, Any]],
        *,
        system: str = "",
        tools: list[dict[str, Any]] | None = None,
        preferred: str | None = None,
        max_tokens: int | None = None,
        temperature: float | None = None,
        strict_preferred: bool = False,
        context_window_limit: int | None = None,
    ) -> AsyncIterator[Chunk]:
        from deadfall.agent.run_context import current

        ctx = current.get()
        if strict_preferred:
            chain = [p for p in self._profiles if preferred in (p.name, str(p.id))]
            if not chain:
                raise RuntimeError("the selected LLM profile is unavailable")
        else:
            chain = await self.candidates(preferred)
        from deadfall.llmpool.context_budget import ContextBudgetError, check_context_budget

        profile_index = 0
        budget_error = None
        last_provider_error = None
        while profile_index < len(chain):
            profile = chain[profile_index]
            try:
                check_context_budget(
                    messages, system, tools,
                    min(profile.context_window, context_window_limit) if context_window_limit is not None
                    else profile.context_window,
                    profile.max_tokens if max_tokens is None else max_tokens,
                )
            except ContextBudgetError as exc:
                budget_error = exc
                profile_index += 1
                continue
            revision = None
            if ctx and ctx.task_id and not preferred:
                from deadfall.db.connection import pool

                revision = await pool().fetchval(
                    "SELECT t.llm_chain_revision FROM tasks t JOIN task_llm_profiles p ON p.task_id=t.id "
                    "WHERE t.id=$1 AND p.profile_id=$2",
                    ctx.task_id,
                    profile.id,
                )
            provider = self._get_provider(profile)
            counts: dict[str, int] = {}
            while True:
                await profile.rate_limit.acquire()
                emitted = False
                chunks = []
                started = time.monotonic()
                failure = None
                from deadfall.db.settings import get_setting
                from deadfall.llmrec.wire import capture_wire
                from deadfall.observability.otel import span as otel_span
                from deadfall.sidequestion.snapshots import checkpoint

                wire_scope = capture_wire(enabled=ctx is not None and await get_setting("llm_record", False))
                wire = wire_scope.__enter__()
                otel_cm = otel_span(
                    f"llm.{profile.model}",
                    kind="LLM",
                    attributes={
                        "llm.model_name": profile.model,
                        "llm.provider": profile.kind.value,
                        "deadfall.profile_name": profile.name,
                        "deadfall.role": ctx.agent_key if ctx else "",
                        "deadfall.task_id": ctx.task_id if ctx and ctx.task_id else None,
                        "session.id": ctx.session_id if ctx and ctx.session_id else (f"task:{ctx.task_id}" if ctx and ctx.task_id else ""),
                    },
                )
                llm_span = otel_cm.__enter__()
                await checkpoint(profile, messages, system, tools, max_tokens)
                probe_claimed = False
                try:
                    breaker_state = profile.breaker.state
                    if breaker_state == BreakerState.OPEN:
                        raise RecoveryProbeInProgress("LLM profile is cooling down")
                    if breaker_state == BreakerState.HALF_OPEN:
                        probe_claimed = profile.breaker.claim_probe()
                        if not probe_claimed:
                            raise RecoveryProbeInProgress("LLM recovery probe already in progress")
                    async for chunk in provider.complete(
                        messages,
                        model=profile.model,
                        system=system,
                        tools=tools,
                        max_tokens=profile.max_tokens if max_tokens is None else max_tokens,
                        temperature=temperature if temperature is not None else profile.temperature,
                    ):
                        chunks.append(chunk)
                        emitted = emitted or bool(
                            chunk.delta_text or chunk.thinking or chunk.tool_name or chunk.tool_input_json
                            or chunk.thinking_signature
                            or (chunk.content_block and chunk.content_block.get("type") == "redacted_thinking")
                        )
                        yield chunk
                    if not emitted:
                        raise EmptyResponseError("provider returned no response")
                    profile.breaker.record_success()
                    await self._persist_health(profile)
                    if revision is not None:
                        self._failure_streaks.pop((ctx.task_id, profile.id), None)
                    await checkpoint(profile, messages, system, tools, max_tokens, chunks=chunks)
                    return
                except RecoveryProbeInProgress:
                    raise
                except Exception as exc:
                    failure = exc
                    is_quota = quota_exhausted(exc)
                    is_policy = content_policy_refusal(exc)
                    if request_error(exc) and not is_quota and not is_policy:
                        raise
                    if revision is not None and is_quota:
                        await self._exhaust_task_profile(ctx.task_id, profile.id, revision, exc)
                    # Once output is delivered, replay would duplicate text/tool calls.
                    category = retry_category(exc)
                    if not emitted and category:
                        counts[category] = counts.get(category, 0) + 1
                        if counts[category] < max(1, getattr(profile.retry_policy, f"retry_{category}")):
                            await asyncio.sleep(getattr(profile.retry_policy, f"interval_{category}"))
                            continue
                    if revision is not None and not emitted and not is_quota and not is_policy and not authentication_error(exc):
                        key = (ctx.task_id, profile.id)
                        streak = self._failure_streaks.get(key, 0) + 1
                        self._failure_streaks[key] = streak
                        if streak < 3:
                            raise
                        self._failure_streaks.pop(key, None)
                        await self._exhaust_task_profile(
                            ctx.task_id,
                            profile.id,
                            revision,
                            RuntimeError(f"profile #{profile.id} failed 3 consecutive calls (last: {exc})"),
                        )
                    if is_quota or authentication_error(exc):
                        profile.breaker.trip()
                    elif not is_policy:
                        profile.breaker.record_failure()
                    if not is_policy:
                        await self._persist_health(profile, exc)
                    if emitted or (revision is None and profile_index == len(chain) - 1):
                        raise
                    last_provider_error = exc
                    break
                except BaseException as exc:
                    failure = exc
                    raise
                finally:
                    try:
                        in_tok = sum(getattr(c, "input_tokens", 0) or 0 for c in chunks)
                        out_tok = sum(getattr(c, "output_tokens", 0) or 0 for c in chunks)
                        cache_read = sum(getattr(c, "cache_read_tokens", 0) or 0 for c in chunks)
                        cache_write = sum(getattr(c, "cache_creation_tokens", 0) or 0 for c in chunks)
                        llm_span.set_many(
                            {
                                "llm.token_count.prompt": in_tok,
                                "llm.token_count.completion": out_tok,
                                "llm.token_count.total": in_tok + out_tok,
                                "llm.token_count.prompt_details.cache_read": cache_read,
                                "llm.token_count.prompt_details.cache_write": cache_write,
                                "output.value": "".join(getattr(c, "delta_text", "") or "" for c in chunks)[:2000],
                            }
                        )
                        if failure is not None:
                            llm_span.record_error(failure)
                        if probe_claimed:
                            profile.breaker.release_probe()
                        if ctx is not None:
                            from deadfall.llmrec.capture import meter

                            await meter(profile, messages, system, tools, chunks, started, failure, wire=wire)
                    finally:
                        otel_cm.__exit__(None, None, None)
                        wire_scope.__exit__(None, None, None)
            if revision is not None:
                # A user may replace/reset the chain while an old provider is in
                # flight. Re-resolve rather than trying the obsolete local tail.
                chain = await self.candidates(preferred, rotate=False)
                profile_index = 0
            else:
                profile_index += 1
        if last_provider_error is not None:
            raise last_provider_error
        if budget_error is not None:
            raise budget_error

    async def close(self) -> None:
        for provider in [*self._providers.values(), *self._retired_providers]:
            if hasattr(provider, "close"):
                await provider.close()
        self._providers.clear()
        self._retired_providers.clear()
