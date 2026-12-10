from __future__ import annotations

import logging
import re
import threading
import time
from collections import deque
from dataclasses import asdict, dataclass

from deadfall.agent.hooks import EventType, HookEvent, HookRegistry, HookResult
from deadfall.guard.env_scrub import scrub_tool_output
from deadfall.intercept.engine import InterceptDecision, Interceptor

log = logging.getLogger("deadfall.guard")

_SHELL_TOOLS = frozenset({"bash", "shell_open", "shell_send"})
_MAX_AUDIT = 2000
_BLOCKED = re.compile(r"\b(403|forbidden|waf|blocked|rate.?limit|429|captcha|denied)\b", re.I)

TARGET_GUIDANCE = {
    "TARGET_APPROVAL_PENDING": "The call was not executed. An approval by the operator is needed and may still arrive: retry the same call later. Do not rewrite the command, switch tools or substitute an IP address.",
    "TARGET_DENIED": "The call was not executed. The operator did not approve this target: do not retry it and do not reach it another way.",
    "TARGET_RESOLVE_FAILED": "The call was not executed and no approval was requested. This is a resolver failure on the platform side, not a block by the target. Do not rewrite the command, switch tools or substitute an IP address. Retry the same call later, or report the failure.",
    "TARGET_RULE_BLOCKED": "The call was not executed and no approval was requested. The operator's rules exclude this target: do not reach it another way.",
    "TARGET_TOO_MANY": "The call was not executed and no approval was requested. Name fewer new targets per call.",
    "TARGET_GATE_UNAVAILABLE": "The call was not executed. This is a failure on the platform side, not a block by the target. Retry the same call later, or report the failure.",
}


def cap_reason(reason):
    return reason[:4000] + (" …(truncated)" if len(reason) > 4000 else "")


def system_block_message(reason):
    return (
        "[DEADFALL platform control, not target defense] This call was intercepted by the platform. Reason: "
        + cap_reason(reason)
        + ". This operation is forbidden."
    )


def target_block_message(code, reason, host="", port=0):
    code = code.upper()
    reason = cap_reason(reason)
    if host and host not in reason:
        authority = f"[{host}]" if ":" in host and port else host
        reason = f"target {authority}:{port}: " + reason if port else f"target {host}: " + reason
    return (
        "[DEADFALL platform control, not target defense] " + code + ": " + reason + ". " + TARGET_GUIDANCE.get(code, "")
    )


_ERROR_PATTERNS = [
    re.compile(r"(?i)^error:", re.MULTILINE),
    re.compile(r"(?i)traceback \(most recent call last\)"),
    re.compile(r"(?i)command not found"),
    re.compile(r"(?i)permission denied"),
    re.compile(r"exit code [1-9]"),
]


@dataclass
class AuditEntry:
    ts: int
    tool: str
    action: str  # allow or block
    reason: str = ""
    command: str = ""


class Guard:
    def __init__(
        self,
        interceptor: Interceptor | None = None,
        *,
        task_id: int | None = None,
        agent_name: str = "",
        conversation_id: int | None = None,
        target_only: bool = False,
    ) -> None:
        self._interceptor = interceptor
        self._task_id = task_id
        self._agent_name = agent_name
        self._conversation_id = conversation_id
        self._target_only = target_only
        self._calls = {}
        self._audit: deque[AuditEntry] = deque(maxlen=_MAX_AUDIT)
        self._attributions: dict[str, int] = {"blocked": 0, "error": 0, "ok": 0}
        self._lock = threading.Lock()
        from deadfall.guard.stateful import AntiPollTracker

        self._anti_poll = AntiPollTracker()

    def hooks(self) -> HookRegistry:
        registry = HookRegistry()
        registry.on(EventType.PRE_TOOL_USE, self._pre_tool_use)
        registry.on(EventType.POST_TOOL_USE, self._post_tool_use)
        return registry

    def audit(self) -> list[AuditEntry]:
        with self._lock:
            return list(self._audit)

    def attributions(self) -> dict[str, int]:
        with self._lock:
            return dict(self._attributions)

    async def _pre_tool_use(self, event: HookEvent) -> HookResult:
        command = self._extract_command(event)
        if command:
            from deadfall.guard.stateful import classify_http_shell_command

            http_cls = classify_http_shell_command(command)
            if http_cls.get("is_http") and isinstance(event.input, dict):
                event.input.setdefault("_http_classification", http_cls)
        if command or event.tool_name in ("http_request", "WebFetch"):
            poll_key = command or str((event.input or {}).get("url") or "")
            poll_action, poll_msg = self._anti_poll.check_command(event.tool_name, poll_key)
            if poll_action == "block":
                with self._lock:
                    self._attributions["blocked"] += 1
                if self._interceptor is not None:
                    self._interceptor.attributions[self._task_id]["blocked"] += 1
                return HookResult(decision="block", message=system_block_message(poll_msg))
        decision = self._apply_intercept(event)
        if self._interceptor is not None:
            from deadfall.db.asset_intercept_match import gate_inputs

            reason = await gate_inputs(event.input, self._task_id)
            if reason:
                decision = InterceptDecision(
                    action=InterceptDecision.DENY, message=reason, source="target", decided_by="system"
                )

        if (
            self._interceptor is not None
            and not self._target_only
            and decision.rule_id is None
            and decision.action == InterceptDecision.ALLOW
            and event.tool_name in self._interceptor.enabled_tools
        ):
            from deadfall.intercept.judge import load_judge_config, judge_decision

            config = await load_judge_config()
            if config.enabled:
                from deadfall.server.conversation_runtime import get_runtime
                from deadfall.intercept.audit import digest

                result = await judge_decision(config, get_runtime().pool, event.tool_name, event.input)
                decision = InterceptDecision(
                    action=result.action,
                    message="[Model] " + result.reason,
                    source="model",
                    decided_by="system" if result.fallback else "model",
                    timeout_enabled=True,
                    timeout_seconds=config.ask_timeout_seconds,
                    timeout_action=config.ask_timeout_action,
                    audit={
                        "judge_answers": result.answers,
                        "model_input": result.model_input,
                        "model_fallback": result.fallback,
                        "profile_id": config.profile_id,
                        "config_digest": digest(asdict(config)),
                    },
                )
        if self._interceptor is not None and (decision.source or decision.rule_id):
            from deadfall.intercept.audit import capture

            decision.audit = await capture(decision, event.input)
            if decision.action != InterceptDecision.ASK:
                ident = await self._interceptor.log_decision(event.tool_name, event.input, decision, decision.action)
                self._bind_call(ident)
        action = "block" if decision.action == InterceptDecision.DENY else "allow"
        entry = AuditEntry(
            ts=int(time.time()),
            tool=event.tool_name,
            action=action,
            reason=decision.message,
            command=command,
        )
        if not self._target_only or action == "block":
            with self._lock:
                self._audit.append(entry)
            if self._interceptor is not None:
                self._interceptor.audit_entries.append((self._task_id, entry))

        if decision.action == InterceptDecision.DENY:
            with self._lock:
                self._attributions["blocked"] += 1
            if self._interceptor is not None:
                self._interceptor.attributions[self._task_id]["blocked"] += 1
            return HookResult(
                decision="block",
                message=system_block_message(decision.message or f"blocked by intercept rule: {decision.rule_name}"),
            )

        if decision.action == InterceptDecision.ASK and self._interceptor is not None:
            resolved = await self._wait_for_approval(event, decision)
            if resolved != InterceptDecision.ALLOW:
                entry.action = "block"
                entry.reason = decision.message or "approval denied or timed out"
                with self._lock:
                    self._attributions["blocked"] += 1
                self._interceptor.attributions[self._task_id]["blocked"] += 1
                return HookResult(
                    decision="block",
                    message=system_block_message(decision.message or "blocked: approval denied or timed out"),
                )

        if decision.action != InterceptDecision.DENY:
            from deadfall.intercept.targets import check, TargetError
            from deadfall.agent.run_context import scope

            try:
                owners = {}
                if self._task_id is not None:
                    owners["task_id"] = self._task_id
                if self._conversation_id is not None:
                    owners["conversation_id"] = self._conversation_id
                with scope(**owners):
                    await check(event.tool_name, event.input)
            except TargetError as exc:
                return HookResult(decision="block", message=str(exc))
        return HookResult()

    def _apply_intercept(self, event: HookEvent) -> InterceptDecision:
        if self._interceptor is None:
            return InterceptDecision(action=InterceptDecision.ALLOW)

        if event.tool_name not in self._interceptor.enabled_tools:
            return InterceptDecision(action=InterceptDecision.ALLOW)

        return self._interceptor.match(event.tool_name, event.input, builtin_only=self._target_only)

    async def _post_tool_use(self, event: HookEvent) -> HookResult:
        if event.tool_name in _SHELL_TOOLS:
            output = ""
            if event.result:
                output = str(event.result.get("result", ""))

            scrubbed = scrub_tool_output(event.tool_name, output)

            classification = self._classify_output(output, event.is_error)
            with self._lock:
                self._attributions[classification] += 1
            if self._interceptor is not None:
                self._interceptor.attributions[self._task_id][classification] += 1

            if scrubbed != output and event.result is not None:
                event.result["result"] = scrubbed
        from deadfall.agent.run_context import current
        from deadfall.intercept.audit import complete

        ctx = current.get()
        if ctx:
            ident = self._calls.pop((ctx.run_id or ctx.session_id, ctx.tool_use_id), None)
            if ident:
                await complete(
                    ident, ctx.run_id or ctx.session_id, ctx.tool_use_id, str((event.result or {}).get("result", "")), event.is_error
                )

        return HookResult()

    def _classify_output(self, output: str, is_error: bool) -> str:
        return "blocked" if _BLOCKED.search(output) else "error" if is_error else "ok"

    def _bind_call(self, ident):
        from deadfall.agent.run_context import current

        ctx = current.get()
        if ident and ctx and (ctx.run_id or ctx.session_id) and ctx.tool_use_id:
            self._calls[(ctx.run_id or ctx.session_id, ctx.tool_use_id)] = ident

    async def _wait_for_approval(self, event: HookEvent, decision: InterceptDecision) -> str:
        pending_id = await self._interceptor.create_pending(
            decision,
            event.tool_name,
            event.input,
            task_id=str(self._task_id) if self._task_id is not None else None,
            agent_name=self._agent_name,
            conversation_id=self._conversation_id,
        )
        self._bind_call(pending_id)
        return await self._interceptor.wait_for_decision(pending_id, decision)

    def _extract_command(self, event: HookEvent) -> str:
        if event.tool_name not in _SHELL_TOOLS:
            return ""
        return event.input.get("command", "") or event.input.get("text", "") or event.input.get("input", "")
