from __future__ import annotations

from dataclasses import dataclass, field
from enum import StrEnum
from typing import Any, Callable
import inspect


class EventType(StrEnum):
    PRE_TOOL_USE = "PreToolUse"
    POST_TOOL_USE = "PostToolUse"
    POST_TOOL_USE_FAILURE = "PostToolUseFailure"
    USER_PROMPT_SUBMIT = "UserPromptSubmit"
    SESSION_START = "SessionStart"
    SESSION_END = "SessionEnd"
    STOP = "Stop"
    SUBAGENT_START = "SubagentStart"


@dataclass
class HookEvent:
    type: EventType
    tool_name: str = ""
    input: dict[str, Any] = field(default_factory=dict)
    result: dict[str, Any] | None = None
    is_error: bool = False
    prompt: str = ""
    agent_type: str = ""
    messages: list[Any] = field(default_factory=list)


@dataclass
class HookResult:
    decision: str = ""
    message: str = ""
    updated_input: dict[str, Any] | None = None
    additional_context: str = ""
    prevent_continuation: bool = False


HookFunc = Callable[[HookEvent], HookResult]


class HookRegistry:
    def __init__(self) -> None:
        self._by_type: dict[EventType, list[HookFunc]] = {}

    def on(self, event_type: EventType, func: HookFunc) -> HookRegistry:
        self._by_type.setdefault(event_type, []).append(func)
        return self

    def pre_tool_use(self, name: str, input_dict: dict[str, Any]) -> tuple[bool, str, dict[str, Any] | None]:
        event = HookEvent(type=EventType.PRE_TOOL_USE, tool_name=name, input=input_dict)
        updated: dict[str, Any] | None = None
        for func in self._by_type.get(EventType.PRE_TOOL_USE, []):
            result = func(event)
            if result.decision == "block":
                return True, result.message, None
            if result.updated_input is not None:
                updated = result.updated_input
                event.input = updated
        return False, "", updated

    async def pre_tool_use_async(
        self, name: str, input_dict: dict[str, Any]
    ) -> tuple[bool, str, dict[str, Any] | None]:
        """Run both ordinary hooks and approval hooks on the session's loop."""
        event = HookEvent(type=EventType.PRE_TOOL_USE, tool_name=name, input=input_dict)
        updated = None
        for func in self._by_type.get(EventType.PRE_TOOL_USE, []):
            result = func(event)
            if inspect.isawaitable(result):
                result = await result
            if result.decision == "block":
                return True, result.message, None
            if result.updated_input is not None:
                updated = result.updated_input
                event.input = updated
        return False, "", updated

    def post_tool_use(
        self,
        name: str,
        input_dict: dict[str, Any],
        result_dict: dict[str, Any],
        is_error: bool,
    ) -> None:
        event = HookEvent(
            type=EventType.POST_TOOL_USE,
            tool_name=name,
            input=input_dict,
            result=result_dict,
            is_error=is_error,
        )
        for func in self._by_type.get(EventType.POST_TOOL_USE, []):
            result = func(event)
            if inspect.isawaitable(result):
                import asyncio
                try:
                    asyncio.get_running_loop().create_task(result)
                except RuntimeError:
                    asyncio.run(result)
        if is_error:
            event.type = EventType.POST_TOOL_USE_FAILURE
            for func in self._by_type.get(EventType.POST_TOOL_USE_FAILURE, []):
                func(event)

    async def post_tool_use_async(self, name, input_dict, result_dict, is_error):
        event = HookEvent(type=EventType.POST_TOOL_USE, tool_name=name, input=input_dict,
                          result=result_dict, is_error=is_error)
        kinds = [EventType.POST_TOOL_USE]
        if is_error:
            kinds.append(EventType.POST_TOOL_USE_FAILURE)
        for kind in kinds:
            event.type = kind
            for func in self._by_type.get(kind, []):
                result = func(event)
                if inspect.isawaitable(result):
                    await result

    def stop(self, messages: list[Any]) -> tuple[bool, list[str], str]:
        event = HookEvent(type=EventType.STOP, messages=messages)
        prevent = False
        blocking_errors: list[str] = []
        combined_message = ""
        for func in self._by_type.get(EventType.STOP, []):
            result = func(event)
            if result.prevent_continuation:
                prevent = True
                if result.message:
                    blocking_errors.append(result.message)
            if result.message:
                combined_message = result.message
        return prevent, blocking_errors, combined_message

    def fire_user_prompt_submit(self, prompt: str) -> str:
        event = HookEvent(type=EventType.USER_PROMPT_SUBMIT, prompt=prompt)
        parts: list[str] = []
        for func in self._by_type.get(EventType.USER_PROMPT_SUBMIT, []):
            result = func(event)
            if result.additional_context:
                parts.append(result.additional_context)
        return "\n".join(parts)

    def fire_session_start(self) -> None:
        event = HookEvent(type=EventType.SESSION_START)
        for func in self._by_type.get(EventType.SESSION_START, []):
            func(event)

    def fire_session_end(self) -> None:
        event = HookEvent(type=EventType.SESSION_END)
        for func in self._by_type.get(EventType.SESSION_END, []):
            func(event)

    def fire_subagent_start(self, agent_type: str) -> None:
        event = HookEvent(type=EventType.SUBAGENT_START, agent_type=agent_type)
        for func in self._by_type.get(EventType.SUBAGENT_START, []):
            func(event)
