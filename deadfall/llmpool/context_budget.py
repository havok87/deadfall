"""Deterministic context refusals, separate from transport/profile failures."""
import json
import math


class ContextBudgetError(RuntimeError):
    pass


def check_context_budget(messages, system, tools, window, max_tokens=0):
    request = {"messages": messages, "system": system, "tools": tools or []}
    estimate = math.ceil(len(json.dumps(request, ensure_ascii=False, default=str)) / 4)
    total = estimate + max(0, max_tokens) + 512
    if total > window:
        raise ContextBudgetError(
            f"Context budget exceeded: estimated input, output reservation and framing "
            f"require {total} tokens; configured window is {window}. "
            "Protected context cannot fit. Increase the context window or start a new session."
        )
