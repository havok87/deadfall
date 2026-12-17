from __future__ import annotations

import asyncio
import json
import logging
import itertools
import time
from dataclasses import dataclass, field
from typing import Any, AsyncIterator

from deadfall.llmpool.pool import LLMPool
from deadfall.llmpool.provider import Chunk
from deadfall.agent.compaction import compact_messages
from deadfall.agent.hooks import HookRegistry
from deadfall.agent.permission import Behavior, Decision, PermissionContext, evaluate
from deadfall.agent.tools import ToolRegistry
from deadfall.agent.run_context import activity, tool_usage
from deadfall.agent.untrusted import model_messages

log = logging.getLogger("deadfall.agent.session")

_READ_ONLY_TOOLS = frozenset({"read_file", "dns_lookup", "digest", "http_request"})


@dataclass
class TokenUsage:
    input_tokens: int = 0
    output_tokens: int = 0


@dataclass
class AgentSession:
    pool: LLMPool
    registry: ToolRegistry
    system_prompt: str = ""
    messages: list[dict[str, Any]] = field(default_factory=list)
    usage: TokenUsage = field(default_factory=TokenUsage)
    max_context_tokens: int | None = None
    max_turns: int = 50
    preferred_profile: str | None = None
    hooks: HookRegistry | None = None
    permission_ctx: PermissionContext | None = None
    pending_messages: list[str] = field(default_factory=list)
    run_timeout_seconds: float = 0
    wrapup_prompt: str = ""
    wrapup_max_turns: int = 10
    deadline_unix: float = 0
    stop_reason: str = field(default="", init=False)
    generated_messages: list[dict[str, Any]] = field(default_factory=list, init=False)
    _cancelled: bool = field(default=False, init=False, repr=False)
    _dynamic_context_window: bool = field(default=False, init=False, repr=False)
    _model_compaction: Any = field(default=None, init=False, repr=False)
    _tool_query: str = field(default="", init=False, repr=False)
    _settling: bool = field(default=False, init=False, repr=False)
    _budget_settling: bool = field(default=False, init=False, repr=False)
    _last_assistant: dict | None = field(default=None, init=False, repr=False)
    _fail_loop: Any = field(default=None, init=False, repr=False)
    _fail_loop_reason: str = field(default="", init=False, repr=False)

    def _budget(self):
        from deadfall.agent.run_context import current

        ctx = current.get()
        return (ctx.budget_meter or ctx.budget_ledger) if ctx else None

    def _append_message(self, message):
        self.messages.append(message)
        self.generated_messages.append(message)

    def _budget_exhausted(self):
        from deadfall.agent.run_context import current

        ctx = current.get()
        meter = self._budget()
        return bool(meter and meter.exhausted and not self._settling and not (ctx and ctx.budget_wrapup))

    async def _complete(self):
        from deadfall.llmrec.capture import metered_attempts

        budget = self._budget()
        attempts = [0]
        marker = metered_attempts.set(attempts)
        tokens = 0
        try:
            messages, tools = model_messages(self.messages), self._schemas() or None
            options = {}
            if self._model_compaction is not None:
                from deadfall.llmpool.context_budget import check_context_budget
                if isinstance(self.pool, LLMPool):
                    options["context_window_limit"] = self.max_context_tokens
                else:
                    check_context_budget(messages, self.system_prompt, tools, self.max_context_tokens)
            async for chunk in self.pool.complete(
                messages, system=self.system_prompt, tools=tools,
                preferred=self.preferred_profile, **options,
            ):
                tokens += chunk.input_tokens + chunk.output_tokens
                yield chunk
        finally:
            # LLMPool meters each real attempt (including retries). Scripted and
            # embedded providers without that hook are counted here exactly once.
            metered_attempts.reset(marker)
            if budget and not attempts[0]:
                budget.record(tokens)

    def _schemas(self):
        from deadfall.agent.tool_projection import configured
        deferred = getattr(self.registry, "deferred", None)
        return configured(self._tool_query, self.registry.schemas(), getattr(deferred, "tools", ()))

    async def _configure_compaction(self):
        from deadfall.agent.run_context import current
        from deadfall.db.settings import get_setting
        ctx = current.get()
        if not ctx or not ctx.work_dir:
            return
        try:
            if not await get_setting("noa_compaction", False):
                return
            from deadfall.agent.model_compaction import ModelCompaction
            from pathlib import Path
            root = Path(ctx.work_dir)
            # All session archives share the run data root, including worker subdirectories.
            for parent in (root, *root.parents):
                if parent.name in ("tasks", "conversations"):
                    root = parent.parent
                    break
            compactor = ModelCompaction(self, root, ctx.session_id)
            self.registry.register(compactor.tool())
            self.system_prompt += compactor.prompt
            self._model_compaction = compactor
        except Exception:
            log.exception("Model compaction setup failed; retaining built-in compaction")

    def __post_init__(self):
        self._dynamic_context_window = self.max_context_tokens is None
        if self.max_context_tokens is None:
            self.max_context_tokens = 100_000

    def cancel(self) -> None:
        self._cancelled = True

    def _prepare(self):
        from deadfall.agent.fail_loop import FailLoopDetector

        self.generated_messages = []
        self._fail_loop = FailLoopDetector()
        self._fail_loop_reason = ""
        self.registry = self.registry.copy()
        if self._model_compaction is not None:
            self.registry._tools.pop("Compress", None)
            self.system_prompt = self.system_prompt.replace(self._model_compaction.prompt, "", 1)
            self._model_compaction = None
        deferred = getattr(self.registry, "deferred", None)
        if deferred:
            for message in self.messages:
                content = message.get("content")
                if not isinstance(content, list):
                    continue
                for block in content:
                    if not isinstance(block, dict) or block.get("type") != "tool_use":
                        continue
                    name, inp = block.get("name", ""), block.get("input") or {}
                    if name == "Skill":
                        deferred.unlock_skill(inp.get("name") or inp.get("skill"))
                    elif name.startswith("skill_"):
                        deferred.unlock_skill(name[6:])

    async def _finished(self):
        from deadfall.sidequestion.snapshots import finish

        await finish(self.messages)
        if getattr(self.registry, "shells", None):
            await self.registry.shells.close_owner()

    async def _compact(self):
        if self._dynamic_context_window and hasattr(self.pool, "candidates"):
            profiles = await self.pool.candidates(self.preferred_profile, rotate=False)
            profile = profiles[0]
            overhead = (len(self.system_prompt) + len(json.dumps(self._schemas(), default=str))) // 4
            self.max_context_tokens = (
                profile.context_window if self._model_compaction is not None
                else max(1, profile.context_window - profile.max_tokens - overhead)
            )
        if self._model_compaction is None:
            self.messages = compact_messages(self.messages, self.max_context_tokens)

    async def run(self, user_message: str) -> str:
        import uuid
        from contextlib import nullcontext
        from deadfall.agent.run_context import scope, current
        with scope(run_id=uuid.uuid4().hex) if current.get() else nullcontext():
            return await self._run_session(user_message)

    async def _run_session(self, user_message: str) -> str:
        from deadfall.agent.budget import BudgetReached

        self._prepare()
        self._tool_query = user_message
        await self._configure_compaction()
        try:
            try:
                async with asyncio.timeout(self.run_timeout_seconds or None):
                    result = await self._run(user_message)
            except TimeoutError:
                self.stop_reason = "timeout"
                result = ""
            except BudgetReached:
                self.stop_reason, result = "budget", ""
            if self.stop_reason in ("timeout", "max_turns", "budget") and (self.wrapup_prompt or self.stop_reason == "budget") and not self._cancelled:
                result = await self._settle() or result
            return result
        finally:
            await self._finished()

    async def _settle(self):
        reason, turns = self.stop_reason, self.max_turns
        remaining = min(120, max(0, self.deadline_unix - time.time())) if self.deadline_unix else 120
        if remaining <= 0:
            return ""
        self._settling = True
        self._budget_settling = reason == "budget"
        self.max_turns = min(self.wrapup_max_turns or 10, 2) if self._budget_settling else self.wrapup_max_turns or 10
        try:
            # Settlement is bounded independently and remains cancellable by the
            # owning task's deadline or the operator's Stop action.
            async with asyncio.timeout(remaining):
                from deadfall.agent.budget import WORKER_WRAPUP
                from deadfall.agent.run_context import scope

                with scope(budget_wrapup=self._budget_settling):
                    return await self._run(WORKER_WRAPUP if self._budget_settling else self.wrapup_prompt)
        except TimeoutError:
            return ""
        finally:
            self.max_turns = turns
            self.stop_reason = reason
            self._settling = False
            self._budget_settling = False

    async def _run(self, user_message: str) -> str:
        self.stop_reason = ""
        if user_message:
            self._append_message({"role": "user", "content": user_message})
        final_text = ""

        for turn in range(self.max_turns) if self.max_turns > 0 else itertools.count():
            if self._cancelled:
                self.stop_reason = "cancelled"
                break
            if self._budget_exhausted():
                self.stop_reason = "budget"
                break

            while self.pending_messages:
                self._append_message({"role": "user", "content": self.pending_messages.pop(0)})

            await self._compact()

            text, tool_calls = await self._llm_turn()
            final_text = text

            if not tool_calls:
                self._append_message(self._last_assistant or {"role": "assistant", "content": text})
                if self.hooks:
                    prevent, errors, _ = self.hooks.stop(self.messages)
                    if prevent and errors:
                        self._append_message(
                            {
                                "role": "user",
                                "content": "\n".join(errors),
                            }
                        )
                        continue
                self.stop_reason = "completed"
                break

            assistant_content: list[dict[str, Any]] = []
            if text:
                assistant_content.append({"type": "text", "text": text})
            for tc in tool_calls:
                assistant_content.append(
                    {
                        "type": "tool_use",
                        "id": tc["id"],
                        "name": tc["name"],
                        "input": tc["input"],
                    }
                )
            self._append_message(self._last_assistant or {"role": "assistant", "content": assistant_content})

            tool_results = await self._execute_tools(tool_calls)
            self._append_message(
                {
                    "role": "user",
                    "content": tool_results,
                }
            )
            if self._fail_loop is not None:
                for tc, res in zip(tool_calls, tool_results):
                    reason = self._fail_loop.record(
                        tc.get("name", ""),
                        tc.get("input"),
                        str(res.get("content", "")),
                        bool(res.get("is_error")),
                    )
                    if reason:
                        self.stop_reason = "fail_loop"
                        self._fail_loop_reason = reason
                        return reason

        if not self.stop_reason:
            self.stop_reason = "budget" if self._budget_exhausted() else "max_turns"
        return final_text

    async def run_stream(self, user_message: str) -> AsyncIterator[Chunk]:
        import uuid
        from contextlib import nullcontext
        from deadfall.agent.run_context import scope, current
        with scope(run_id=uuid.uuid4().hex) if current.get() else nullcontext():
            async for chunk in self._stream_session(user_message):
                yield chunk

    async def _stream_session(self, user_message: str) -> AsyncIterator[Chunk]:
        from deadfall.agent.budget import BudgetReached

        self._prepare()
        self._tool_query = user_message
        await self._configure_compaction()
        try:
            try:
                async with asyncio.timeout(self.run_timeout_seconds or None):
                    async for chunk in self._run_stream(user_message):
                        yield chunk
            except TimeoutError:
                self.stop_reason = "timeout"
            except BudgetReached:
                self.stop_reason = "budget"
            if self.stop_reason in ("timeout", "max_turns", "budget") and (self.wrapup_prompt or self.stop_reason == "budget") and not self._cancelled:
                text = await self._settle()
                if text:
                    yield Chunk(delta_text=text)
        finally:
            await self._finished()

    async def _run_stream(self, user_message: str) -> AsyncIterator[Chunk]:
        self.stop_reason = ""
        if user_message:
            self._append_message({"role": "user", "content": user_message})

        for turn in range(self.max_turns) if self.max_turns > 0 else itertools.count():
            if self._cancelled:
                self.stop_reason = "cancelled"
                break
            if self._budget_exhausted():
                self.stop_reason = "budget"
                break

            while self.pending_messages:
                self._append_message({"role": "user", "content": self.pending_messages.pop(0)})

            await self._compact()

            from deadfall.llmpool.content import TurnContent
            assembled = TurnContent()

            async for chunk in self._complete():
                self.usage.input_tokens += chunk.input_tokens
                self.usage.output_tokens += chunk.output_tokens

                assembled.add(chunk)
                if chunk.delta_text:
                    yield chunk

                if chunk.thinking:
                    yield chunk

            parsed_calls = assembled.calls

            if not parsed_calls:
                self._append_message(assembled.message())
                if self.hooks:
                    prevent, errors, _ = self.hooks.stop(self.messages)
                    if prevent and errors:
                        self._append_message(
                            {
                                "role": "user",
                                "content": "\n".join(errors),
                            }
                        )
                        continue
                self.stop_reason = "completed"
                break

            self._append_message(assembled.message())

            tool_results = await self._execute_tools(parsed_calls)
            self._append_message({"role": "user", "content": tool_results})
            if self._fail_loop is not None:
                for tc, res in zip(parsed_calls, tool_results):
                    reason = self._fail_loop.record(
                        tc.get("name", ""),
                        tc.get("input"),
                        str(res.get("content", "")),
                        bool(res.get("is_error")),
                    )
                    if reason:
                        self.stop_reason = "fail_loop"
                        self._fail_loop_reason = reason
                        yield Chunk(delta_text=f"\n[Paused: {reason}]")
                        return

        if not self.stop_reason:
            self.stop_reason = "budget" if self._budget_exhausted() else "max_turns"

    async def _llm_turn(self) -> tuple[str, list[dict[str, Any]]]:
        from deadfall.llmpool.content import TurnContent
        assembled = TurnContent()
        self._last_assistant = None

        async for chunk in self._complete():
            self.usage.input_tokens += chunk.input_tokens
            self.usage.output_tokens += chunk.output_tokens

            assembled.add(chunk)
        self._last_assistant = assembled.message()
        return assembled.text, assembled.calls

    async def _execute_tools(self, tool_calls: list[dict[str, Any]]) -> list[dict[str, Any]]:
        from deadfall.agent.run_context import scope

        async def _run_one(call: dict[str, Any]) -> list[dict[str, Any]]:
            with scope(tool_use_id=call["id"]):
                return await self._execute_tools_inner([call])

        results: list[dict[str, Any]] = []
        idx = 0
        total = len(tool_calls)
        while idx < total:
            if tool_calls[idx].get("name") in _READ_ONLY_TOOLS:
                batch: list[dict[str, Any]] = []
                while idx < total and tool_calls[idx].get("name") in _READ_ONLY_TOOLS:
                    batch.append(tool_calls[idx])
                    idx += 1
                if len(batch) > 1:
                    grouped = await asyncio.gather(*(_run_one(c) for c in batch))
                    for item in grouped:
                        results.extend(item)
                else:
                    results.extend(await _run_one(batch[0]))
            else:
                results.extend(await _run_one(tool_calls[idx]))
                idx += 1
        return results

    async def _execute_tools_inner(self, tool_calls):
        results: list[dict[str, Any]] = []
        for tc in tool_calls:
            name = tc["name"]
            inp = tc["input"]
            if self._settling and (
                name in ("bash", "Bash", "http_request", "shell_open", "shell_send", "ExecuteExtraTool")
                or name.startswith("mcp_")
            ):
                results.append({
                    "type": "tool_result", "tool_use_id": tc["id"],
                    "content": "Run budget exhausted: persist existing results without starting new probes.",
                    "is_error": True,
                })
                continue
            resolved_tool = None
            if name == "ExecuteExtraTool" and isinstance(inp, dict):
                try:
                    deferred = getattr(self.registry, "deferred", None)
                    if deferred is None:
                        raise ValueError("no deferred tools available")
                    resolved_tool = deferred.resolve(inp.get("name") or inp.get("tool"))
                    name = resolved_tool.name
                    inp = inp.get("arguments", inp.get("input", {}))
                    if isinstance(inp, str):
                        inp = json.loads(inp)
                except (ValueError, TypeError) as exc:
                    results.append(
                        {"type": "tool_result", "tool_use_id": tc["id"], "content": str(exc), "is_error": True}
                    )
                    continue
            if not isinstance(inp, dict):
                error = "error: tool arguments must be a valid JSON object"
                if "invalid_input" in tc:
                    error += "\nReceived arguments: " + tc["invalid_input"][:4000]
                results.append(
                    {
                        "type": "tool_result",
                        "tool_use_id": tc["id"],
                        "content": error,
                        "is_error": True,
                    }
                )
                continue
            from deadfall.agent.budget import WRITEBACK, WORKER_WRAPUP
            from deadfall.agent.run_context import current

            ctx = current.get()
            meter = self._budget()
            budget_block = meter and (
                self._budget_settling or meter.exhausted or (ctx and ctx.budget_wrapup)
            )
            allowed = WRITEBACK | ({"prove_goal", "goal_met", "list_facts", "list_findings", "node_detail",
                                    "graph_overview", "expand_digest"} if ctx and ctx.agent_key == "planner" else set())
            if budget_block and name not in allowed:
                results.append({"type": "tool_result", "tool_use_id": tc["id"], "content": WORKER_WRAPUP, "is_error": True})
                continue
            await activity("tool_use", tool=name, tool_use_id=tc["id"], detail=json.dumps(inp), summary=name)

            if self.hooks:
                blocked, msg, updated = await self.hooks.pre_tool_use_async(name, inp)
                if blocked:
                    await activity(
                        "tool_result", tool=name, tool_use_id=tc["id"], detail=msg or "blocked", is_error=True
                    )
                    results.append(
                        {
                            "is_error": True,
                            "type": "tool_result",
                            "tool_use_id": tc["id"],
                            "content": msg or f"error: tool {name} blocked by hook",
                        }
                    )
                    continue
                if updated is not None:
                    inp = updated

            if self.permission_ctx:

                def _ask(t: str, i: dict[str, Any]) -> Decision:
                    return Decision(behavior=Behavior.DENY, message="interactive approval not available")

                decision = evaluate(
                    name,
                    inp,
                    is_read_only=name in _READ_ONLY_TOOLS,
                    tool_decision=None,
                    ctx=self.permission_ctx,
                    ask=_ask,
                )
                if decision.behavior == Behavior.DENY:
                    await activity(
                        "tool_result", tool=name, tool_use_id=tc["id"], detail=decision.message, is_error=True
                    )
                    results.append(
                        {
                            "is_error": True,
                            "type": "tool_result",
                            "tool_use_id": tc["id"],
                            "content": decision.message or f"error: tool {name} denied by permission policy",
                        }
                    )
                    if self.hooks:
                        await self.hooks.post_tool_use_async(name, inp, {"error": decision.message}, True)
                    continue

            from deadfall.observability.otel import span as otel_span

            with otel_span(
                f"tool.{name}",
                kind="TOOL",
                attributes={
                    "tool.name": name,
                    "tool.call.id": tc["id"],
                    "input.value": json.dumps(inp, default=str)[:4000],
                },
            ) as tool_span:
                tool = resolved_tool or self.registry.get(name)
                if tool is None:
                    result_text = f"error: unknown tool {name}"
                    is_error = True
                else:
                    is_error = False
                    try:
                        # Override defaults are scalar-only and fill omitted, null or
                        # empty-string values, preserving explicit false and zero.
                        inp = dict(inp)
                        for key, prop in tool.input_schema.get("properties", {}).items():
                            if (
                                isinstance(prop, dict)
                                and prop.get("type") in ("string", "integer", "number", "boolean")
                                and prop.get("default") is not None
                                and (key not in inp or inp[key] is None or inp[key] == "")
                            ):
                                inp[key] = prop["default"]
                        try:
                            await tool_usage(name)
                        except Exception as exc:
                            from deadfall.db.intent_leases import LeaseLost
                            if isinstance(exc, LeaseLost):
                                raise
                            log.exception("tool usage recording failed for %s", name)
                        result_text = await asyncio.wait_for(
                            tool.execute(inp),
                            timeout=300,
                        )
                    except asyncio.TimeoutError:
                        result_text = f"error: tool {name} timed out"
                        is_error = True
                    except Exception as e:
                        from deadfall.db.intent_leases import LeaseLost
                        if isinstance(e, LeaseLost):
                            raise
                        result_text = f"error: {e}"
                        is_error = True
                tool_span.set_many({"tool.is_error": is_error, "output.value": str(result_text)[:4000]})

            if self.hooks:
                output = {"result": result_text}
                await self.hooks.post_tool_use_async(name, inp, output, is_error)
                result_text = output["result"]

            if isinstance(result_text, str) and len(result_text) > 16_384:
                from deadfall.agent.compaction import spill_oversized_tool_output
                from deadfall.agent.run_context import current as current_run_ctx

                ctx = current_run_ctx.get()
                if ctx and ctx.work_dir:
                    result_text = spill_oversized_tool_output(result_text, ctx.work_dir, tc["id"])

            await activity("tool_result", tool=name, tool_use_id=tc["id"], detail=result_text, is_error=is_error)
            results.append(
                {
                    "is_error": is_error,
                    "type": "tool_result",
                    "tool_use_id": tc["id"],
                    "content": result_text,
                }
            )
        return results
