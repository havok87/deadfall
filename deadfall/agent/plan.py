from __future__ import annotations

import threading
from typing import Any, Callable

from deadfall.agent.permission import Mode
from deadfall.agent.tools import Tool

Approver = Callable[[str], tuple[bool, str]]


class PlanController:
    def __init__(
        self,
        start: Mode = Mode.DEFAULT,
        target: Mode = Mode.ACCEPT_EDITS,
    ) -> None:
        self._lock = threading.Lock()
        self._mode = start
        self._target = target
        self._pre_plan: Mode | None = None

    @property
    def mode(self) -> Mode:
        with self._lock:
            return self._mode

    @property
    def in_plan(self) -> bool:
        with self._lock:
            return self._mode == Mode.PLAN

    def enter(self) -> None:
        with self._lock:
            self._pre_plan = self._mode
            self._mode = Mode.PLAN

    def _approve(self) -> None:
        with self._lock:
            self._mode = self._target
            self._pre_plan = None


def enter_plan_tool(controller: PlanController) -> Tool:
    async def execute(params: dict[str, Any]) -> str:
        controller.enter()
        return "Entered plan mode. Propose a plan, then use ExitPlanMode to submit it for approval."

    return Tool(
        name="EnterPlanMode",
        description="Enter plan mode to draft a plan before making changes.",
        input_schema={"type": "object", "properties": {}},
        execute=execute,
    )


def exit_plan_tool(controller: PlanController, approver: Approver) -> Tool:
    async def execute(params: dict[str, Any]) -> str:
        if not controller.in_plan:
            return "Not currently in plan mode."

        plan_text = params.get("plan", "")
        approved, feedback = approver(plan_text)

        if approved:
            controller._approve()
            return plan_text

        return feedback

    return Tool(
        name="ExitPlanMode",
        description="Submit a plan for approval to exit plan mode.",
        input_schema={
            "type": "object",
            "properties": {
                "plan": {"type": "string", "description": "The proposed plan."},
            },
            "required": ["plan"],
        },
        execute=execute,
    )


def plan_tools(controller: PlanController, approver: Approver) -> list[Tool]:
    return [enter_plan_tool(controller), exit_plan_tool(controller, approver)]
