from __future__ import annotations

import logging
from abc import ABC, abstractmethod
from dataclasses import dataclass
from typing import Any, AsyncIterator

import json

import anthropic
import openai
from deadfall.llmrec.wire import instrument

log = logging.getLogger("deadfall.llmpool.provider")


@dataclass
class Chunk:
    delta_text: str = ""
    tool_use_id: str | None = None
    tool_name: str | None = None
    tool_index: int | None = None
    tool_input_json: str = ""
    thinking: str = ""
    thinking_format: str = ""
    thinking_signature: str = ""
    content_index: int | None = None
    content_block: dict[str, Any] | None = None
    finish_reason: str | None = None
    input_tokens: int = 0
    output_tokens: int = 0
    cache_read_tokens: int = 0
    cache_write_tokens: int = 0


def _base_url(url, *, anthropic_api=False):
    if not url:
        return None
    url = url.strip().rstrip("/")
    suffixes = ("/v1/messages", "/messages") if anthropic_api else ("/chat/completions", "/responses")
    for suffix in suffixes:
        if url.endswith(suffix):
            url = url[: -len(suffix)]
            break
    # The Anthropic SDK itself supplies /v1/messages.
    if anthropic_api and url.endswith("/v1"):
        url = url[:-3]
    return url


def ollama_base_url(url: str | None) -> str:
    base = _base_url(url) or "http://localhost:11434/v1"
    return base if base.endswith("/v1") else base + "/v1"


def _extra_headers(options, *, system="", model=""):
    from deadfall.agent.run_context import current
    from deadfall.llmpool.cache import affinity_headers

    ctx = current.get()
    key = options.get("session_header_key")
    headers = {}
    if key and ctx and ctx.session_id:
        headers[key] = ctx.session_id
    headers.update(affinity_headers(options, system=system, model=model, ctx=ctx))
    user_agent = validate_user_agent(options.get("user_agent", ""))
    if user_agent:
        headers["User-Agent"] = user_agent
    return {"extra_headers": headers} if headers else {}


def validate_user_agent(value):
    value = value or ""
    if not isinstance(value, str):
        raise ValueError("User-Agent must be text")
    value = value.strip()
    if any(ord(c) < 32 or ord(c) == 127 for c in value):
        raise ValueError("User-Agent cannot contain control characters")
    if len(value.encode("utf-8")) > 256:
        raise ValueError("User-Agent must be at most 256 UTF-8 bytes")
    return value


def _pin_redirect_credentials(client, base_url: str, default_url: str):
    """Ensure LLM API credentials are never forwarded across cross-origin redirects (PARITY-042)."""
    from deadfall.guard.hardening import origin_of, strip_auth_on_cross_origin_redirect

    initial = origin_of(base_url or default_url)

    async def _guard_request(request):
        strip_auth_on_cross_origin_redirect(initial, request)

    hooks = getattr(client, "event_hooks", None)
    if isinstance(hooks, dict):
        hooks.setdefault("request", []).append(_guard_request)
    return client


def _anthropic_http_client(proxy=""):
    # Some SDK releases add environment proxy mounts even with trust_env=False.
    # Supplying a native transport bypasses that SDK default-construction branch.
    import importlib
    wire = importlib.import_module(next(
        cls.__module__.split(".")[0] for cls in anthropic.DefaultAsyncHttpxClient.__mro__
        if cls.__module__.startswith("httpx")
    ))
    return anthropic.DefaultAsyncHttpxClient(
        transport=wire.AsyncHTTPTransport(trust_env=False), proxy=proxy or None, trust_env=False)


def _usage(usage, *, chat=False, anthropic_api=False, **fields):
    if not usage:
        return Chunk(**fields)
    cached = getattr(usage, "cache_read_input_tokens", 0) or 0
    details = getattr(usage, "prompt_tokens_details" if chat else "input_tokens_details", None)
    if details:
        cached = getattr(details, "cached_tokens", 0) or 0
    writes = getattr(usage, "cache_creation_input_tokens", 0) or 0
    input_tokens = getattr(usage, "prompt_tokens" if chat else "input_tokens", 0) or 0
    return Chunk(
        input_tokens=input_tokens + cached + writes if anthropic_api else input_tokens,
        output_tokens=getattr(usage, "completion_tokens" if chat else "output_tokens", 0) or 0,
        cache_read_tokens=cached,
        cache_write_tokens=writes,
        **fields,
    )


class LLMProvider(ABC):
    @abstractmethod
    async def complete(
        self,
        messages: list[dict[str, Any]],
        *,
        model: str,
        system: str = "",
        tools: list[dict[str, Any]] | None = None,
        max_tokens: int = 4096,
        temperature: float = 0.0,
    ) -> AsyncIterator[Chunk]:
        ...
        yield  # pragma: no cover


class AnthropicProvider(LLMProvider):
    def __init__(self, api_key: str, base_url: str | None = None, **options) -> None:
        self.options = options
        auth_mode = str(options.get("auth_mode") or "").strip().lower()
        kwargs: dict[str, Any] = {"max_retries": 0}
        if auth_mode == "bearer":
            kwargs["auth_token"] = api_key
        else:
            kwargs["api_key"] = api_key
        if options.get("proxy"):
            kwargs["http_client"] = _anthropic_http_client(options["proxy"])
        if options.get("http_client"):
            kwargs["http_client"] = options["http_client"]
        kwargs["http_client"] = _pin_redirect_credentials(
            instrument(kwargs.get("http_client") or _anthropic_http_client()),
            base_url,
            "https://api.anthropic.com",
        )
        if base_url:
            kwargs["base_url"] = _base_url(base_url, anthropic_api=True)
        self._client = anthropic.AsyncAnthropic(**kwargs)

    async def complete(
        self,
        messages: list[dict[str, Any]],
        *,
        model: str,
        system: str = "",
        tools: list[dict[str, Any]] | None = None,
        max_tokens: int = 4096,
        temperature: float = 0.0,
    ) -> AsyncIterator[Chunk]:
        from deadfall.llmpool.cache import anthropic_system_blocks

        kwargs: dict[str, Any] = {
            "model": model,
            "messages": [translated for message in messages
                         if (translated := _translate_msg_for_anthropic(message)) is not None],
            "max_tokens": max_tokens or 4096,
        }
        kwargs.update(_extra_headers(self.options, system=system, model=model))
        if system:
            kwargs["system"] = anthropic_system_blocks(system, cache_ttl=str(self.options.get("cache_ttl") or ""))
        if tools:
            kwargs["tools"] = [
                {
                    "name": t["name"],
                    "description": t.get("description", ""),
                    "input_schema": t["input_schema"],
                }
                for t in tools
            ]

        thinking = self.options.get("thinking_type")
        if effort := self.options.get("reasoning_effort"):
            kwargs["output_config"] = {"effort": effort}
        if thinking:
            kwargs["thinking"] = {"type": thinking}
            if thinking == "enabled":
                kwargs["thinking"]["budget_tokens"] = min(1024, max(1, kwargs["max_tokens"] - 1))
        if not self.options.get("streaming", True):
            response = await self._client.messages.create(**kwargs)
            for index, block in enumerate(response.content):
                if block.type == "text":
                    yield Chunk(delta_text=block.text, content_index=index)
                elif block.type == "tool_use":
                    yield Chunk(
                        tool_use_id=block.id,
                        tool_name=block.name,
                        tool_input_json=json.dumps(block.input),
                        tool_index=index,
                        content_index=index,
                    )
                elif block.type == "thinking":
                    yield Chunk(thinking=block.thinking, thinking_format="anthropic",
                                thinking_signature=getattr(block, "signature", ""), content_index=index)
                elif block.type == "redacted_thinking":
                    yield Chunk(content_block={"type": "redacted_thinking", "data": block.data}, content_index=index)
            yield _usage(response.usage, anthropic_api=True, finish_reason=response.stop_reason)
            return
        # Anthropic usage events are cumulative snapshots, with optional final
        # input/cache echoes. Merge raw buckets before normalizing input.
        usage_state = {name: 0 for name in ("input_tokens", "output_tokens", "cache_read_input_tokens", "cache_creation_input_tokens")}
        emitted_usage = {name: 0 for name in ("input_tokens", "output_tokens", "cache_read_tokens", "cache_write_tokens")}
        async with self._client.messages.stream(**kwargs) as stream:
            async for event in stream:
                chunk = _map_anthropic_event(event)
                if chunk is not None:
                    if event.type in ("message_start", "message_delta"):
                        usage = getattr(event.message, "usage", None) if event.type == "message_start" else event.usage
                        for name in usage_state:
                            value = getattr(usage, name, None)
                            if value is not None:
                                usage_state[name] = max(usage_state[name], value)
                        from types import SimpleNamespace
                        totals = _usage(SimpleNamespace(**usage_state), anthropic_api=True)
                        for name, previous in emitted_usage.items():
                            value = getattr(totals, name)
                            setattr(chunk, name, value - previous)
                            emitted_usage[name] = value
                    yield chunk

    async def close(self) -> None:
        await self._client.close()


def _map_anthropic_event(event: Any) -> Chunk | None:
    t = event.type
    if t == "content_block_start":
        block = event.content_block
        if block.type == "tool_use":
            return Chunk(
                tool_use_id=block.id,
                tool_name=block.name,
                tool_index=event.index,
                content_index=event.index,
                tool_input_json=json.dumps(block.input) if getattr(block, "input", None) else "",
            )
        if block.type == "thinking":
            return Chunk(content_index=event.index, content_block={
                "type": "thinking", "thinking": block.thinking or "", "signature": getattr(block, "signature", "") or ""})
        if block.type == "redacted_thinking":
            return Chunk(content_index=event.index, content_block={"type": "redacted_thinking", "data": block.data})
        if block.type == "text" and block.text:
            return Chunk(delta_text=block.text, content_index=event.index)
        return None
    if t == "content_block_delta":
        d = event.delta
        if d.type == "text_delta":
            return Chunk(delta_text=d.text, content_index=event.index)
        if d.type == "input_json_delta":
            return Chunk(tool_input_json=d.partial_json, tool_index=event.index, content_index=event.index)
        if d.type == "thinking_delta":
            return Chunk(thinking=d.thinking, thinking_format="anthropic", content_index=event.index)
        if d.type == "signature_delta":
            return Chunk(thinking_signature=d.signature, thinking_format="anthropic", content_index=event.index)
        return None
    if t == "message_delta":
        return Chunk(
            finish_reason=event.delta.stop_reason or "",
            output_tokens=getattr(event.usage, "output_tokens", 0),
        )
    if t == "message_start":
        usage = getattr(event.message, "usage", None)
        if usage:
            return _usage(usage, anthropic_api=True)
    return None


def _translate_msg_for_anthropic(message):
    content = message.get("content")
    if message.get("role") != "assistant" or not isinstance(content, list):
        return message
    # Generic reasoning is retained in durable history, not forged into native
    # signed state. Also handle unsigned thinking saved by older versions.
    translated = [block for block in content if block.get("type") != "reasoning"
                  and not (block.get("type") == "thinking" and not block.get("signature"))]
    if not translated:
        return None
    return {**message, "content": translated}


class OpenAIProvider(LLMProvider):
    """Covers OpenAI, OpenAI-compatible endpoints, and Ollama."""

    def __init__(
        self,
        api_key: str = "ollama",
        base_url: str | None = None,
        **options,
    ) -> None:
        self.options = options
        kwargs: dict[str, Any] = {"api_key": api_key, "max_retries": 0}
        if options.get("proxy"):
            kwargs["http_client"] = openai.DefaultAsyncHttpxClient(proxy=options["proxy"], trust_env=False)
        if options.get("http_client"):
            kwargs["http_client"] = options["http_client"]
        kwargs["http_client"] = _pin_redirect_credentials(
            instrument(kwargs.get("http_client") or openai.DefaultAsyncHttpxClient(trust_env=False)),
            base_url,
            "https://api.openai.com/v1",
        )
        if base_url:
            kwargs["base_url"] = _base_url(base_url)
        self._client = openai.AsyncOpenAI(**kwargs)

    async def complete(
        self,
        messages: list[dict[str, Any]],
        *,
        model: str,
        system: str = "",
        tools: list[dict[str, Any]] | None = None,
        max_tokens: int = 4096,
        temperature: float = 0.0,
    ) -> AsyncIterator[Chunk]:
        msgs = []
        for m in messages:
            translated = _translate_msg_for_openai(m)
            if isinstance(translated, list):
                msgs.extend(translated)
            else:
                msgs.append(translated)
        from deadfall.llmpool.cache import strip_boundary

        if system:
            msgs = [{"role": "system", "content": strip_boundary(system)}] + msgs

        kwargs: dict[str, Any] = {
            "model": model,
            "messages": msgs,
            "max_tokens": max_tokens,
            "temperature": temperature,
            "stream": True,
            "stream_options": {"include_usage": True},
        }
        kwargs.update(_extra_headers(self.options, system=system, model=model))
        if not max_tokens:
            kwargs.pop("max_tokens")
        elif self.options.get("max_tokens_field") == "max_completion_tokens":
            kwargs["max_completion_tokens"] = kwargs.pop("max_tokens")
        if self.options.get("reasoning_effort"):
            kwargs["reasoning_effort"] = self.options["reasoning_effort"]
        # Self-hosted OpenAI-compatible servers (TensorFold/vLLM/SGLang serving
        # Qwen, GLM, DeepSeek, etc.) default thinking ON and ignore
        # reasoning_effort="". The only reliable off switch is the chat-template
        # flag, merged to the top-level body by the SDK's extra_body.
        # thinking_type="disabled" means "force off".
        if self.options.get("thinking_type") == "disabled":
            extra_body = dict(kwargs.get("extra_body") or {})
            ctk = dict(extra_body.get("chat_template_kwargs") or {})
            ctk.setdefault("enable_thinking", False)
            extra_body["chat_template_kwargs"] = ctk
            kwargs["extra_body"] = extra_body
        if tools:
            kwargs["tools"] = [
                {
                    "type": "function",
                    "function": {
                        "name": t["name"],
                        "description": t.get("description", ""),
                        "parameters": t["input_schema"],
                    },
                }
                for t in tools
            ]

        if not self.options.get("streaming", True):
            kwargs["stream"] = False
            kwargs.pop("stream_options", None)
            response = await self._client.chat.completions.create(**kwargs)
            for choice in response.choices:
                if choice.message.content:
                    yield Chunk(delta_text=choice.message.content)
                for index, call in enumerate(choice.message.tool_calls or []):
                    yield Chunk(
                        tool_use_id=call.id,
                        tool_name=call.function.name,
                        tool_input_json=call.function.arguments,
                        tool_index=index,
                    )
            if response.usage:
                yield _usage(response.usage, chat=True)
            return
        stream = await self._client.chat.completions.create(**kwargs)
        async with stream:
            async for event in stream:
                if event.usage:
                    yield _usage(event.usage, chat=True)
                for choice in event.choices:
                    delta = choice.delta
                    if delta.content:
                        yield Chunk(delta_text=delta.content)
                    if getattr(delta, "reasoning_content", None):
                        yield Chunk(thinking=delta.reasoning_content)
                    for call in delta.tool_calls or []:
                        yield Chunk(
                            tool_use_id=call.id,
                            tool_name=call.function.name if call.function else None,
                            tool_input_json=call.function.arguments or "" if call.function else "",
                            tool_index=call.index,
                        )
                    if choice.finish_reason:
                        yield Chunk(finish_reason=choice.finish_reason)

    async def close(self) -> None:
        await self._client.close()


def _translate_msg_for_openai(msg: dict[str, Any]) -> dict[str, Any]:
    content = msg.get("content")
    if not isinstance(content, list):
        return msg

    tool_uses = [b for b in content if b.get("type") == "tool_use"]
    tool_results = [b for b in content if b.get("type") == "tool_result"]

    if tool_uses and msg.get("role") == "assistant":
        text_parts = [b["text"] for b in content if b.get("type") == "text"]
        translated: dict[str, Any] = {
            "role": "assistant",
            "tool_calls": [
                {
                    "id": tu["id"],
                    "type": "function",
                    "function": {
                        "name": tu["name"],
                        "arguments": json.dumps(tu["input"]),
                    },
                }
                for tu in tool_uses
            ],
        }
        if text_parts:
            translated["content"] = "\n".join(text_parts)
        return translated

    if tool_results:
        return [
            {
                "role": "tool",
                "tool_call_id": tr["tool_use_id"],
                "content": tr.get("content", ""),
            }
            for tr in tool_results
        ]

    if msg.get("role") == "assistant" and any(b.get("type") in ("reasoning", "thinking", "redacted_thinking") for b in content):
        # Provider-specific signatures remain in durable history. OpenAI only
        # receives the public text of this assistant turn on a mixed chain.
        return {**msg, "content": "\n".join(b["text"] for b in content if b.get("type") == "text")}
    return msg


def _map_openai_event(event: Any) -> Chunk | None:
    if event.usage:
        return Chunk(
            input_tokens=event.usage.prompt_tokens or 0,
            output_tokens=event.usage.completion_tokens or 0,
        )
    if not event.choices:
        return None
    choice = event.choices[0]
    delta = choice.delta
    if delta is None:
        return None

    c = Chunk()
    if choice.finish_reason:
        c.finish_reason = choice.finish_reason

    if delta.content:
        c.delta_text = delta.content

    if delta.tool_calls:
        tc = delta.tool_calls[0]
        if tc.id:
            c.tool_use_id = tc.id
        if tc.function:
            if tc.function.name:
                c.tool_name = tc.function.name
            if tc.function.arguments:
                c.tool_input_json = tc.function.arguments

    if not c.delta_text and not c.tool_use_id and not c.tool_name and not c.tool_input_json and not c.finish_reason:
        return None
    return c


class ResponsesProvider(OpenAIProvider):
    """Responses wire format with explicit function-call/result history."""

    async def complete(self, messages, *, model, system="", tools=None, max_tokens=4096, temperature=0.0):
        items = []
        for msg in messages:
            content = msg.get("content", "")
            if not isinstance(content, list):
                items.append({"role": msg["role"], "content": content})
                continue
            text = []
            for block in content:
                if block.get("type") == "tool_use":
                    items.append(
                        {
                            "type": "function_call",
                            "call_id": block["id"],
                            "name": block["name"],
                            "arguments": json.dumps(block["input"]),
                        }
                    )
                elif block.get("type") == "tool_result":
                    items.append(
                        {
                            "type": "function_call_output",
                            "call_id": block["tool_use_id"],
                            "output": block.get("content", ""),
                        }
                    )
                elif block.get("type") == "text":
                    text.append(block["text"])
            if text:
                items.append({"role": msg["role"], "content": "\n".join(text)})
        from deadfall.llmpool.cache import strip_boundary

        kwargs = {"model": model, "input": items, "stream": self.options.get("streaming", True)}
        kwargs.update(_extra_headers(self.options, system=system, model=model))
        if system:
            kwargs["instructions"] = strip_boundary(system)
        if max_tokens:
            kwargs["max_output_tokens"] = max_tokens
        if self.options.get("reasoning_effort"):
            kwargs["reasoning"] = {"effort": self.options["reasoning_effort"]}
        if tools:
            kwargs["tools"] = [
                {
                    "type": "function",
                    "name": t["name"],
                    "description": t.get("description", ""),
                    "parameters": t["input_schema"],
                    "strict": False,
                }
                for t in tools
            ]
        response = await self._client.responses.create(**kwargs)
        if not kwargs["stream"]:
            for index, item in enumerate(response.output):
                if item.type == "function_call":
                    yield Chunk(
                        tool_index=index, tool_use_id=item.call_id, tool_name=item.name, tool_input_json=item.arguments
                    )
                elif item.type == "message":
                    for block in item.content:
                        if block.type == "output_text":
                            yield Chunk(delta_text=block.text)
            if response.usage:
                yield _usage(response.usage)
            return
        async with response:
            async for event in response:
                kind = event.type
                if kind == "response.output_text.delta":
                    yield Chunk(delta_text=event.delta)
                elif kind == "response.output_item.added" and event.item.type == "function_call":
                    yield Chunk(
                        tool_index=event.output_index, tool_use_id=event.item.call_id, tool_name=event.item.name
                    )
                elif kind == "response.function_call_arguments.delta":
                    yield Chunk(tool_index=event.output_index, tool_input_json=event.delta)
                elif kind == "response.reasoning_summary_text.delta":
                    yield Chunk(thinking=event.delta)
                elif kind == "response.completed":
                    usage = event.response.usage
                    yield _usage(usage, finish_reason="stop")
                elif kind == "response.incomplete":
                    yield _usage(event.response.usage, finish_reason="length")
                elif kind in ("response.failed", "error"):
                    raise RuntimeError(str(getattr(event, "error", event)))
