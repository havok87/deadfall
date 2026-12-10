"""API routes for Shared Browser console (PARITY-033)."""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends, HTTPException
from fastapi.responses import Response

from deadfall.browser.manager import get_browser_manager
from deadfall.server.auth import require_auth, require_permission

router = APIRouter(prefix="/api/browser", tags=["browser"], dependencies=[Depends(require_auth)])


@router.get("/status")
async def browser_status() -> dict[str, Any]:
    return await get_browser_manager().status()


@router.put("/config")
async def browser_config(body: dict[str, Any]) -> dict[str, Any]:
    try:
        await get_browser_manager().set_novnc_url(str(body.get("novnc_url") or ""))
    except ValueError as exc:
        raise HTTPException(400, str(exc)) from exc
    return await get_browser_manager().status()


@router.post("/start", dependencies=[Depends(require_permission("browser:use"))])
@router.post("/session/start", dependencies=[Depends(require_permission("browser:use"))])
async def browser_start(body: dict[str, Any] | None = None) -> dict[str, Any]:
    payload = body or {}
    try:
        return await get_browser_manager().start_session(
            url=str(payload.get("url") or ""),
            width=int(payload.get("width") or 1280),
            height=int(payload.get("height") or 800),
        )
    except ValueError as exc:
        raise HTTPException(400, str(exc)) from exc
    except RuntimeError as exc:
        raise HTTPException(409, str(exc)) from exc


@router.post("/stop")
@router.post("/session/stop")
async def browser_stop() -> dict[str, Any]:
    return await get_browser_manager().stop_session()


@router.post("/navigate")
async def browser_navigate(body: dict[str, Any]) -> dict[str, Any]:
    try:
        return await get_browser_manager().navigate(str(body.get("url") or ""))
    except ValueError as exc:
        raise HTTPException(400, str(exc)) from exc
    except RuntimeError as exc:
        raise HTTPException(409, str(exc)) from exc


@router.post("/action")
async def browser_action(body: dict[str, Any]) -> dict[str, Any]:
    try:
        return await get_browser_manager().action(
            str(body.get("kind") or ""),
            x=int(body.get("x") or 0),
            y=int(body.get("y") or 0),
            text=str(body.get("text") or ""),
            key=str(body.get("key") or ""),
            delta_y=int(body.get("delta_y") or 0),
        )
    except ValueError as exc:
        raise HTTPException(400, str(exc)) from exc
    except RuntimeError as exc:
        raise HTTPException(409, str(exc)) from exc


@router.get("/screenshot")
async def browser_screenshot() -> Response:
    try:
        png = await get_browser_manager().screenshot()
    except RuntimeError as exc:
        raise HTTPException(409, str(exc)) from exc
    return Response(content=png, media_type="image/png", headers={"Cache-Control": "no-store"})
