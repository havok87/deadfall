"""Live worker handles; PostgreSQL remains the durable source of intent state."""

import asyncio

_sessions: dict[str, object] = {}
_tasks: dict[str, asyncio.Task] = {}


def register(intent_id, session):
    key = str(intent_id)
    _sessions[key] = session
    _tasks[key] = asyncio.current_task()


def unregister(intent_id):
    key = str(intent_id)
    # A stale worker must not remove its successor's live cancellation handle.
    if _tasks.get(key) is asyncio.current_task():
        _sessions.pop(key, None)
        _tasks.pop(key, None)


def interrupt(intent_id):
    key = str(intent_id)
    if session := _sessions.get(key):
        session.cancel()
    if task := _tasks.get(key):
        task.cancel()


async def stop(intent_id):
    task = _tasks.get(str(intent_id))
    interrupt(intent_id)
    if task and task is not asyncio.current_task():
        await asyncio.gather(task, return_exceptions=True)


def send(intent_id, message):
    if session := _sessions.get(str(intent_id)):
        session.pending_messages.append(message)
        return True
    return False
