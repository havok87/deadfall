"""API routes for per-task container sandbox status and fail-closed cleanup (PARITY-041)."""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends, HTTPException

from deadfall.sandbox.runner import SandboxCleanupError, get_sandbox_runner
from deadfall.server.auth import require_auth

router = APIRouter(prefix="/api/sandbox", tags=["sandbox"], dependencies=[Depends(require_auth)])


@router.get("/status")
async def sandbox_status() -> dict[str, Any]:
    return get_sandbox_runner().status()


@router.post("/tasks/{task_id}/cleanup")
async def cleanup_task_sandbox(task_id: int) -> dict[str, Any]:
    try:
        return await get_sandbox_runner().cleanup_task(task_id)
    except SandboxCleanupError as exc:
        raise HTTPException(500, str(exc)) from exc
