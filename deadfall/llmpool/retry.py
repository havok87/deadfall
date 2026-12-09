from __future__ import annotations

import asyncio
import logging
import re
from dataclasses import dataclass
from typing import Any, Awaitable, Callable, TypeVar

log = logging.getLogger("deadfall.llmpool.retry")

T = TypeVar("T")


@dataclass
class RetryPolicy:
    retry_connect: int = 3
    retry_empty: int = 2
    retry_stream: int = 2
    interval_connect: float = 1.0
    interval_empty: float = 0.5
    interval_stream: float = 0.5


class ConnectionError_(Exception):
    pass


class EmptyResponseError(Exception):
    pass


class StreamInterruptedError(Exception):
    pass


_ERROR_MAP: dict[type, tuple[str, str]] = {
    ConnectionError_: ("retry_connect", "interval_connect"),
    EmptyResponseError: ("retry_empty", "interval_empty"),
    StreamInterruptedError: ("retry_stream", "interval_stream"),
}


async def with_retry(
    policy: RetryPolicy,
    fn: Callable[..., Awaitable[T]],
    *args: Any,
    **kwargs: Any,
) -> T:
    counts: dict[str, int] = {}
    while True:
        try:
            return await fn(*args, **kwargs)
        except Exception as exc:
            category = retry_category(exc)
            if category is None:
                raise
            counts[category] = counts.get(category, 0) + 1
            if counts[category] >= max(1, getattr(policy, f"retry_{category}")):
                raise
            await asyncio.sleep(getattr(policy, f"interval_{category}"))


def retry_category(exc: Exception) -> str | None:
    if quota_exhausted(exc):
        return None
    if isinstance(exc, EmptyResponseError):
        return "empty"
    if isinstance(exc, StreamInterruptedError):
        return "stream"
    if isinstance(exc, (ConnectionError_, ConnectionError, TimeoutError)):
        return "connect"
    if type(exc).__name__ in {
        "APIConnectionError",
        "APITimeoutError",
        "ConnectError",
        "ConnectTimeout",
        "ReadError",
        "ReadTimeout",
        "RemoteProtocolError",
        "RateLimitError",
        "InternalServerError",
    }:
        return "connect"
    status = getattr(exc, "status_code", None)
    if isinstance(status, int) and (status == 429 or status >= 500):
        return "connect"
    return None


def request_error(exc: Exception) -> bool:
    """A client/request error needs correction, not another provider."""
    status = getattr(exc, "status_code", None)
    return isinstance(status, int) and 400 <= status < 500 and status not in (401, 402, 403, 408, 429)


def content_policy_refusal(exc: Exception) -> bool:
    """HTTP 400 content-policy / safety-filter refusals can fail over to another provider (#918)."""
    status = getattr(exc, "status_code", None)
    if status != 400:
        return False
    text = str(exc).lower()
    return any(
        marker in text
        for marker in (
            "content_policy",
            "content policy",
            "content filter",
            "content_filter",
            "content management policy",
            "safety system",
            "safety filter",
            "prohibited_content",
            "content_moderation",
            "usage policy",
            "inappropriate content",
            "violates our policies",
            "output blocked by content filtering",
        )
    )


def authentication_error(exc: Exception) -> bool:
    """Rejected credentials belong to this profile and may be bypassed."""
    return getattr(exc, "status_code", None) in (401, 403)


def quota_exhausted(exc: Exception) -> bool:
    """Account exhaustion is permanent; request/token-rate limits are not."""
    status = getattr(exc, "status_code", None)
    text = str(exc).lower()
    if status in (401, 403) or (isinstance(status, int) and status >= 500):
        return False
    if re.search(r"(?:status|http)[ :=]*(?:401|403|5\d\d)", text):
        return False
    if re.search(
        r"rate.?limit|too many requests|per.?minute|per.?second|requestsperminute|tokensperminute|\btpm\b|\brpm\b", text
    ):
        return False
    return status == 402 or any(
        marker in text
        for marker in (
            "insufficient_quota",
            "quota_exceeded",
            "quota exceeded",
            "quota exhausted",
            "quota has been exhausted",
            "exceeded your current quota",
            "billing_hard_limit",
            "billing hard limit",
            "billing_not_active",
            "credit balance",
            "insufficient credit",
            "insufficient balance",
            "balance is too low",
            "payment required",
            "insufficient funds",
            "out of credit",
            "credit used up",
            "in arrears",
            "resource_exhausted",
        )
    )
