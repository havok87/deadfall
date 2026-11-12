from __future__ import annotations

import asyncio
import logging
import json
import re
from collections import deque, defaultdict
from dataclasses import dataclass
from typing import Any

from deadfall.db.connection import pool

log = logging.getLogger("deadfall.intercept")

DEFAULT_ENABLED_TOOLS = frozenset({"bash", "http_request", "write_file"})


@dataclass
class InterceptDecision:
    action: str  # allow, deny, ask
    message: str = ""
    rule_id: int | None = None
    rule_name: str = ""
    timeout_enabled: bool = True
    timeout_seconds: int = 60
    timeout_action: str = "deny"

    ALLOW = "allow"
    DENY = "deny"
    ASK = "ask"


@dataclass
class CompiledRule:
    rule: dict[str, Any]
    pattern: re.Pattern[str] | None = None


class Interceptor:
    def __init__(
        self,
        enabled_tools: frozenset[str] | None = None,
    ) -> None:
        self.enabled_tools: frozenset[str] = DEFAULT_ENABLED_TOOLS if enabled_tools is None else enabled_tools
        self._compiled: list[CompiledRule] = []
        self._pending_events: dict[int, asyncio.Event] = {}
        self._pending_decisions: dict[int, str] = {}
        self.audit_entries = deque(maxlen=2000)
        self.attributions = defaultdict(lambda: {"blocked": 0, "error": 0, "ok": 0})

    def load_rules(self, rules: list[dict[str, Any]]) -> None:
        self._compiled.clear()
        for rule in rules:
            compiled = None
            if rule.get("match_type") == "regex" and rule.get("pattern"):
                try:
                    compiled = re.compile(rule["pattern"])
                except re.error:
                    log.warning("invalid regex in rule %s: %s", rule.get("id"), rule.get("pattern"))
            self._compiled.append(CompiledRule(rule=rule, pattern=compiled))

    async def load_rules_from_db(self) -> None:
        p = pool()
        rows = await p.fetch("SELECT * FROM intercept_rules WHERE enabled = true ORDER BY priority DESC, id")
        self.load_rules([dict(r) for r in rows])
        from deadfall.db.settings import get_setting

        enabled = await get_setting("intercept.enabled_tools")
        if enabled is not None:
            self.enabled_tools = frozenset(enabled)

    def match(self, tool_name: str, tool_input: dict[str, Any]) -> InterceptDecision:
        for cr in self._compiled:
            rule = cr.rule
            target = tool_name if rule.get("match_target") == "tool_name" else str(tool_input)

            matched = False
            if rule.get("match_type") == "string":
                matched = rule.get("pattern", "") in target
            elif rule.get("match_type") == "regex":
                if cr.pattern is not None:
                    matched = bool(cr.pattern.search(target))

            if matched:
                return InterceptDecision(
                    action=rule.get("action", "allow"),
                    message=rule.get("message", ""),
                    rule_id=rule.get("id"),
                    rule_name=rule.get("name", ""),
                    timeout_enabled=rule.get("timeout_enabled", True),
                    timeout_seconds=rule.get("timeout_seconds", 60),
                    timeout_action=rule.get("timeout_action", "deny"),
                )

        return InterceptDecision(action=InterceptDecision.ALLOW)

    async def create_pending(
        self,
        decision: InterceptDecision,
        tool_name: str,
        tool_input: dict[str, Any],
        *,
        task_id: str | None = None,
        agent_name: str = "",
        conversation_id: int | None = None,
    ) -> int:
        p = pool()
        pending_id = await p.fetchval(
            "INSERT INTO intercept_pending "
            "(rule_id, conversation_id, task_id, agent_name, tool_name, tool_input) "
            "VALUES ($1, $2, $3, $4, $5, $6) RETURNING id",
            decision.rule_id,
            conversation_id,
            task_id,
            agent_name,
            tool_name,
            json.dumps(tool_input),
        )
        self._pending_events[pending_id] = asyncio.Event()
        return pending_id

    async def wait_for_decision(self, pending_id: int, decision: InterceptDecision) -> str:
        evt = self._pending_events.setdefault(pending_id, asyncio.Event())
        if pending_id in self._pending_decisions:
            evt.set()

        timeout = decision.timeout_seconds if decision.timeout_enabled else None
        try:
            await asyncio.wait_for(evt.wait(), timeout=timeout)
        except asyncio.TimeoutError:
            status = await pool().fetchval(
                "UPDATE intercept_pending SET status = 'timeout', decided_at = now() "
                "WHERE id = $1 AND status = 'pending' RETURNING status",
                pending_id,
            )
            if status is None:
                status = await pool().fetchval("SELECT status FROM intercept_pending WHERE id = $1", pending_id)
                return InterceptDecision.ALLOW if status == "allowed" else InterceptDecision.DENY
            return decision.timeout_action if decision.timeout_action in ("allow", "deny") else InterceptDecision.DENY
        except asyncio.CancelledError:
            await pool().execute(
                "UPDATE intercept_pending SET status = 'denied', reason = 'Run cancelled', decided_at = now() "
                "WHERE id = $1 AND status = 'pending'",
                pending_id,
            )
            raise
        finally:
            self._pending_events.pop(pending_id, None)

        result = self._pending_decisions.pop(pending_id, InterceptDecision.DENY)
        return result

    def resolve_pending(self, pending_id: int, status: str) -> None:
        action = InterceptDecision.ALLOW if status == "allowed" else InterceptDecision.DENY
        self._pending_decisions[pending_id] = action
        evt = self._pending_events.get(pending_id)
        if evt is not None:
            evt.set()

    async def _finalize_timeout(self, pending_id: int, timeout_action: str) -> None:
        p = pool()
        await p.execute(
            "UPDATE intercept_pending SET status = $1, decided_at = now() WHERE id = $2",
            "timeout",
            pending_id,
        )

    async def log_decision(
        self,
        tool_name: str,
        tool_input: dict[str, Any],
        decision: InterceptDecision,
        action: str,
    ) -> None:
        try:
            p = pool()
            await p.execute(
                "INSERT INTO intercept_pending (rule_id, tool_name, tool_input, status) VALUES ($1, $2, $3, $4)",
                decision.rule_id,
                tool_name,
                json.dumps(tool_input),
                action,
            )
        except Exception:
            log.debug("failed to log intercept decision", exc_info=True)


_interceptor: Interceptor | None = None


def set_interceptor(value: Interceptor | None) -> None:
    global _interceptor
    _interceptor = value


def get_interceptor() -> Interceptor:
    if _interceptor is None:
        raise RuntimeError("interceptor not initialized")
    return _interceptor
