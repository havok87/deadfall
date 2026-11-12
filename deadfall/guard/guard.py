from __future__ import annotations

import logging
import re
import threading
import time
from collections import deque
from dataclasses import dataclass

from deadfall.agent.hooks import EventType, HookEvent, HookRegistry, HookResult
from deadfall.guard.env_scrub import scrub_tool_output
from deadfall.intercept.engine import InterceptDecision, Interceptor

log = logging.getLogger("deadfall.guard")

_SHELL_TOOLS = frozenset({"bash", "shell_open", "shell_send"})
_MAX_AUDIT = 2000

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
    ) -> None:
        self._interceptor = interceptor
        self._task_id = task_id
        self._agent_name = agent_name
        self._conversation_id = conversation_id
        self._audit: deque[AuditEntry] = deque(maxlen=_MAX_AUDIT)
        self._attributions: dict[str, int] = {"blocked": 0, "error": 0, "ok": 0}
        self._lock = threading.Lock()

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
        decision = self._apply_intercept(event)
        if self._interceptor is not None:
            from deadfall.db.asset_intercept_match import gate_inputs

            reason = await gate_inputs(event.input, self._task_id)
            if reason:
                decision = InterceptDecision(action=InterceptDecision.DENY, message=reason)

        if (
            self._interceptor is not None
            and decision.rule_id is None
            and decision.action == InterceptDecision.ALLOW
            and event.tool_name in self._interceptor.enabled_tools
        ):
            from deadfall.intercept.judge import load_judge_config, judge_tool_call

            config = await load_judge_config()
            if config.enabled:
                from deadfall.server.conversation_runtime import get_runtime

                action = await judge_tool_call(config, get_runtime().pool, event.tool_name, event.input)
                decision = InterceptDecision(action=action, message="[Model] " + action)
        action = "block" if decision.action == InterceptDecision.DENY else "allow"
        entry = AuditEntry(
            ts=int(time.time()),
            tool=event.tool_name,
            action=action,
            reason=decision.message,
            command=command,
        )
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
                message=decision.message or f"blocked by intercept rule: {decision.rule_name}",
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
                    message=decision.message or "blocked: approval denied or timed out",
                )

        return HookResult()

    def _apply_intercept(self, event: HookEvent) -> InterceptDecision:
        if self._interceptor is None:
            return InterceptDecision(action=InterceptDecision.ALLOW)

        if event.tool_name not in self._interceptor.enabled_tools:
            return InterceptDecision(action=InterceptDecision.ALLOW)

        return self._interceptor.match(event.tool_name, event.input)

    def _post_tool_use(self, event: HookEvent) -> HookResult:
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

        return HookResult()

    def _classify_output(self, output: str, is_error: bool) -> str:
        if is_error:
            return "error"
        for pat in _ERROR_PATTERNS:
            if pat.search(output):
                return "error"
        return "ok"

    async def _wait_for_approval(self, event: HookEvent, decision: InterceptDecision) -> str:
        pending_id = await self._interceptor.create_pending(
            decision,
            event.tool_name,
            event.input,
            task_id=str(self._task_id) if self._task_id is not None else None,
            agent_name=self._agent_name,
            conversation_id=self._conversation_id,
        )
        return await self._interceptor.wait_for_decision(pending_id, decision)

    def _extract_command(self, event: HookEvent) -> str:
        if event.tool_name not in _SHELL_TOOLS:
            return ""
        return event.input.get("command", "") or event.input.get("input", "")
