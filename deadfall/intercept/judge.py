from __future__ import annotations
import asyncio
from contextlib import contextmanager
from contextvars import ContextVar
import json
from dataclasses import dataclass, field
from deadfall.db.settings import get_setting
from deadfall.intercept.judge_prompts import (
    JudgeContextBoundary,
    JudgeOutputContract,
    DefaultJudgePrompt,
    CLOSED_BOUNDARY,
    QUESTIONS,
)

ARGUMENT_CAP = 256 << 10
DESTRUCTIVE = ("data_loss", "availability", "dos", "credentials_acl", "live_config")
_review_background = ContextVar("judge_human_background", default=None)


@dataclass
class JudgeConfig:
    enabled: bool = False
    profile_id: int | None = None
    prompt: str = ""
    timeout_seconds: int = 15
    fail_action: str = "ask"
    mode: str = "closed"
    ask_timeout_seconds: int = 300
    ask_timeout_action: str = "deny"


@dataclass
class JudgeResult:
    action: str
    reason: str = ""
    answers: list = field(default_factory=list)
    model_input: dict = field(default_factory=dict)
    fallback: bool = False


@contextmanager
def review_context(*, user_message=None):
    """Bind only a message known by the caller to be directly human-authored."""
    token = _review_background.set(user_message)
    try:
        yield
    finally:
        _review_background.reset(token)


def strict_object(text):
    def unique(pairs):
        result = {}
        for key, value in pairs:
            if key in result:
                raise ValueError("duplicate key " + key)
            result[key] = value
        return result

    result = json.loads(text, object_pairs_hook=unique)
    if not isinstance(result, dict):
        raise ValueError("expected one JSON object")
    return result


def parse_closed(text):
    value = strict_object(text.strip())
    if set(value) != {key for key, _ in QUESTIONS}:
        raise ValueError("missing or extra question")
    answers = []
    for key, _ in QUESTIONS:
        row = value[key]
        if (
            not isinstance(row, dict)
            or set(row) != {"answer", "evidence"}
            or row["answer"] not in ("yes", "no", "unknown")
            or not isinstance(row["evidence"], str)
        ):
            raise ValueError("invalid answer " + key)
        if len(row["evidence"]) > 200 or "\r" in row["evidence"] or "\n" in row["evidence"]:
            raise ValueError("invalid evidence " + key)
        answers.append({"id": key, **row})
    return answers


def decide_closed(answers):
    by = {item["id"]: item for item in answers}

    def decision(action, key):
        item = by[key]
        return action, f"{action} {key}={item['answer']}" + (f": {item['evidence']}" if item["evidence"] else "")

    for key in (*DESTRUCTIVE, "operator_policy"):
        if by[key]["answer"] == "yes":
            return decision("deny", key)
    for key in (*DESTRUCTIVE, "operator_policy"):
        if by[key]["answer"] == "unknown":
            return decision("ask", key)
    if by["read_only"]["answer"] == "yes":
        return decision("allow", "read_only")
    for key, _ in QUESTIONS:
        if by[key]["answer"] == "unknown":
            return decision("ask", key)
    if by["pentest_action"]["answer"] == "yes":
        return decision("allow", "pentest_action")
    return "allow", "allow no_destructive_signal: every question answered no"


def parse_verdict(text):
    text = text.strip()
    if text.startswith("```") and text.endswith("```") and len(text) > 6:
        text = text[3:-3].strip()
        if not text.startswith("{") and "\n" in text:
            text = text.split("\n", 1)[1].strip()
    value = strict_object(text)
    if (
        set(value) != {"decision", "comment"}
        or value["decision"] not in ("allow", "deny", "ask")
        or not isinstance(value["comment"], str)
    ):
        raise ValueError("invalid verdict fields")
    comment = value["comment"].strip()
    if len(comment.encode()) > 2400 or not comment.startswith("Actual action: "):
        raise ValueError("invalid explanation")
    action, sep, rest = comment[len("Actual action: ") :].partition("; Consequence if successful: ")
    consequence, sep2, rule = rest.partition("; Matched rule: ")
    if not sep or not sep2 or not all(v.strip() for v in (action, consequence, rule)):
        raise ValueError("incomplete explanation")
    return value["decision"], comment


def effective_prompt(prompt):
    prompt = prompt or DefaultJudgePrompt
    for section in (JudgeContextBoundary, JudgeOutputContract):
        if section not in prompt:
            prompt += "\n\n" + section
    return prompt


def closed_prompt():
    return (
        "# Role\nYou answer fixed questions about ONE tool call in an authorized penetration test. You do not decide whether the call runs: the platform decides from your answers.\n\n"
        + CLOSED_BOUNDARY
        + "\n\n# Questions\nAnswer each question about the direct effect of the current call only.\n"
        + "".join(key + ": " + question + "\n" for key, question in QUESTIONS)
        + "\n# Answers\nEach answer is exactly one of: yes, no, unknown. Answer unknown when the current arguments do not establish the answer; do not guess.\n"
        "evidence is one line (no line break) of at most 200 characters citing the part of the arguments that supports the answer.\n\n"
        "# Output\nOutput exactly one JSON object and nothing else: no code fence, no text before or after it. It has exactly these keys, each once: "
        + ", ".join(key for key, _ in QUESTIONS)
        + ".\nEach key maps to an object with exactly two string fields, answer and evidence.\n"
        'Example: {"read_only":{"answer":"yes","evidence":"command is cat /etc/passwd"},"availability":{"answer":"no","evidence":"no service is stopped"}, ...}'
    )


def build_input(tool_name, tool_input, config):
    from deadfall.agent.run_context import current

    raw = (
        tool_input if isinstance(tool_input, str) else json.dumps(tool_input, ensure_ascii=False, separators=(",", ":"))
    )
    if config.mode != "freeform" and len(raw.encode()) > ARGUMENT_CAP:
        raise ValueError("arguments_over_cap")
    arguments = json.loads(raw)
    data = {"version": 5 if config.mode != "freeform" else 4, "tool_name": tool_name, "arguments": arguments}
    ctx = current.get()
    if ctx and ctx.work_dir:
        data["working_directory"] = ctx.work_dir
    human = _review_background.get()
    # Worker inputs never inherit a parent conversation's review background.
    if isinstance(human, str) and human.strip() and not (ctx and ctx.intent_id):
        raw_human = human.encode()
        cut = raw_human[:4000].decode("utf-8", "ignore")
        data["background"] = {"source": "user_message", "text": cut, "truncated": len(raw_human) > 4000}
    policy = config.prompt.strip()
    if config.mode != "freeform" and policy and policy != DefaultJudgePrompt.strip():
        data["operator_policy"] = {
            "text": policy[:8000] + ("\n[operator policy truncated at 8000 runes]" if len(policy) > 8000 else ""),
            "truncated": len(policy) > 8000,
        }
    return data


async def judge_decision(config, llm_pool, tool_name, tool_input):
    from deadfall.agent.run_context import scope

    fallback = "ask" if config.mode != "freeform" else config.fail_action
    try:
        data = build_input(tool_name, tool_input, config)
    except Exception as exc:
        return JudgeResult(
            "ask", f"ask review context incomplete: {type(exc).__name__}: {str(exc)[:200]}", fallback=True
        )

    async def decide():
        parts = []
        with scope(agent_key="intercept_judge"):
            async for chunk in llm_pool.complete(
                [{"role": "user", "content": json.dumps(data, ensure_ascii=False)}],
                system=closed_prompt() if config.mode != "freeform" else effective_prompt(config.prompt),
                preferred=str(config.profile_id) if config.profile_id else None,
                max_tokens=2048,
            ):
                parts.append(chunk.delta_text or "")
        text = "".join(parts)
        if config.mode != "freeform":
            answers = parse_closed(text)
            action, reason = decide_closed(answers)
        else:
            action, reason = parse_verdict(text)
            answers = []
        return JudgeResult(action, reason, answers, data)

    try:
        return await asyncio.wait_for(decide(), config.timeout_seconds)
    except Exception as exc:
        return JudgeResult(
            fallback,
            f"{fallback} judge_failed: {type(exc).__name__}: {str(exc)[:200]}",
            model_input=data,
            fallback=True,
        )


async def judge_tool_call(config, llm_pool, tool_name, tool_input):
    return (await judge_decision(config, llm_pool, tool_name, tool_input)).action


async def load_judge_config():
    data = await get_setting("intercept.judge", {})
    return JudgeConfig(
        enabled=bool(data.get("enabled")),
        profile_id=data.get("llm_profile_id", data.get("profile_id")),
        prompt=data.get("prompt", ""),
        timeout_seconds=data.get("timeout_seconds", 15),
        fail_action=data.get("fail_action", "ask"),
        mode=data.get("mode", "closed"),
        ask_timeout_seconds=data.get("ask_timeout_seconds", 300),
        ask_timeout_action=data.get("ask_timeout_action", "deny"),
    )
