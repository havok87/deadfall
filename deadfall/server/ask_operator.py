from __future__ import annotations

import asyncio
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone


@dataclass
class OperatorRequest:
    request_id: str
    task_id: int
    question: str
    context: str
    created_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))


_pending: dict[str, asyncio.Event] = {}
_responses: dict[str, str] = {}
_requests: dict[str, OperatorRequest] = {}


async def create_request(task_id: int, question: str, context: str = "") -> str:
    request_id = uuid.uuid4().hex
    _requests[request_id] = OperatorRequest(
        request_id=request_id,
        task_id=task_id,
        question=question,
        context=context,
    )
    _pending[request_id] = asyncio.Event()
    return request_id


async def wait_for_response(request_id: str, timeout: float = 300) -> str | None:
    event = _pending.get(request_id)
    if event is None:
        return None
    try:
        await asyncio.wait_for(event.wait(), timeout=timeout)
    except asyncio.TimeoutError:
        return None
    return _responses.pop(request_id, None)


def respond(request_id: str, answer: str) -> bool:
    event = _pending.get(request_id)
    if event is None:
        return False
    _responses[request_id] = answer
    event.set()
    _pending.pop(request_id, None)
    _requests.pop(request_id, None)
    return True


def get_request(request_id: str) -> OperatorRequest | None:
    return _requests.get(request_id)


def list_pending(task_id: int | None = None) -> list[OperatorRequest]:
    reqs = list(_requests.values())
    if task_id is not None:
        reqs = [r for r in reqs if r.task_id == task_id]
    return reqs
