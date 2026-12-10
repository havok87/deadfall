"""Shared live browser manager supporting noVNC embed or optional Playwright session (PARITY-033)."""

from __future__ import annotations

import asyncio
import importlib.util
import logging
import os
from typing import Any
from urllib.parse import urlsplit

log = logging.getLogger("deadfall.browser")

_NOVNC_SETTING = "browser.novnc_url"
_manager: SharedBrowserManager | None = None


def validate_browser_url(url: str, *, allow_empty: bool = False) -> str:
    cleaned = str(url or "").strip()
    if not cleaned:
        if allow_empty:
            return ""
        raise ValueError("URL is required")
    if any(ord(ch) < 32 for ch in cleaned):
        raise ValueError("URL cannot contain control characters")
    parsed = urlsplit(cleaned)
    if parsed.scheme.lower() not in ("http", "https") or not parsed.hostname:
        raise ValueError("URL must use http:// or https:// with a valid hostname")
    return cleaned


def playwright_available() -> bool:
    return importlib.util.find_spec("playwright") is not None


class SharedBrowserManager:
    def __init__(self) -> None:
        self._lock = asyncio.Lock()
        self._pw = None
        self._browser = None
        self._context = None
        self._page = None
        self._viewport = {"width": 1280, "height": 800}
        self._current_url = ""
        self._title = ""
        self._last_error = ""
        self._novnc_override: str | None = None

    async def get_novnc_url(self) -> str:
        if self._novnc_override is not None:
            return self._novnc_override
        env_url = os.getenv("DEADFALL_BROWSER_NOVNC_URL", "").strip()
        try:
            from deadfall.db.settings import get_setting

            saved = await get_setting(_NOVNC_SETTING, "")
            if isinstance(saved, str) and saved.strip():
                return saved.strip()
        except Exception:
            pass
        return env_url

    async def set_novnc_url(self, url: str) -> str:
        validated = validate_browser_url(url, allow_empty=True)
        self._novnc_override = validated
        from deadfall.db.settings import set_setting

        await set_setting(_NOVNC_SETTING, validated)
        return validated

    async def status(self) -> dict[str, Any]:
        novnc_url = await self.get_novnc_url()
        pw_avail = playwright_available()
        active = self._page is not None
        if active:
            mode = "playwright"
            try:
                self._current_url = self._page.url or self._current_url
                self._title = await self._page.title()
            except Exception:
                pass
        elif novnc_url:
            mode = "novnc"
        else:
            mode = "unconfigured"
        return {
            "active": active or bool(novnc_url),
            "session_running": active,
            "mode": mode,
            "playwright_available": pw_avail,
            "novnc_url": novnc_url,
            "current_url": self._current_url,
            "title": self._title,
            "viewport": dict(self._viewport),
            "last_error": self._last_error,
        }

    async def start_session(self, *, url: str = "", width: int = 1280, height: int = 800) -> dict[str, Any]:
        if not playwright_available():
            raise RuntimeError(
                "Playwright is not installed in this environment. Install playwright or configure a noVNC URL."
            )
        target = validate_browser_url(url, allow_empty=True)
        w = max(640, min(int(width or 1280), 1920))
        h = max(480, min(int(height or 800), 1200))
        async with self._lock:
            await self._close_locked()
            from playwright.async_api import async_playwright

            try:
                self._pw = await async_playwright().start()
                launch_kwargs: dict[str, Any] = {"headless": True}
                try:
                    from deadfall.agent.egress import execution_proxy

                    proxy = await execution_proxy()
                    if proxy:
                        launch_kwargs["proxy"] = {"server": proxy}
                except Exception:
                    pass
                self._browser = await self._pw.chromium.launch(**launch_kwargs)
                self._context = await self._browser.new_context(
                    viewport={"width": w, "height": h}, ignore_https_errors=True
                )
                self._page = await self._context.new_page()
                self._viewport = {"width": w, "height": h}
                self._last_error = ""
                if target:
                    await self._page.goto(target, wait_until="domcontentloaded", timeout=30000)
                    self._current_url = self._page.url
                    self._title = await self._page.title()
            except Exception as exc:
                self._last_error = str(exc)
                await self._close_locked()
                raise
        return await self.status()

    async def stop_session(self) -> dict[str, Any]:
        async with self._lock:
            await self._close_locked()
        return await self.status()

    async def _close_locked(self) -> None:
        for obj in (self._page, self._context, self._browser):
            if obj is not None:
                try:
                    await obj.close()
                except Exception:
                    pass
        if self._pw is not None:
            try:
                await self._pw.stop()
            except Exception:
                pass
        self._page = None
        self._context = None
        self._browser = None
        self._pw = None
        self._current_url = ""
        self._title = ""

    async def navigate(self, url: str) -> dict[str, Any]:
        target = validate_browser_url(url)
        async with self._lock:
            if self._page is None:
                raise RuntimeError("No active Playwright browser session")
            await self._page.goto(target, wait_until="domcontentloaded", timeout=30000)
            self._current_url = self._page.url
            self._title = await self._page.title()
        return await self.status()

    async def action(
        self,
        kind: str,
        *,
        x: int = 0,
        y: int = 0,
        text: str = "",
        key: str = "",
        delta_y: int = 0,
    ) -> dict[str, Any]:
        act = str(kind or "").strip().lower()
        if act not in ("click", "type", "press", "scroll", "back", "forward", "reload"):
            raise ValueError(f"unsupported browser action: {act}")
        async with self._lock:
            if self._page is None:
                raise RuntimeError("No active Playwright browser session")
            if act == "click":
                await self._page.mouse.click(float(x), float(y))
            elif act == "type":
                await self._page.keyboard.type(str(text))
            elif act == "press":
                await self._page.keyboard.press(str(key or "Enter"))
            elif act == "scroll":
                await self._page.mouse.wheel(0, float(delta_y or 400))
            elif act == "back":
                await self._page.go_back(wait_until="domcontentloaded", timeout=15000)
            elif act == "forward":
                await self._page.go_forward(wait_until="domcontentloaded", timeout=15000)
            elif act == "reload":
                await self._page.reload(wait_until="domcontentloaded", timeout=15000)
            self._current_url = self._page.url
            self._title = await self._page.title()
        return await self.status()

    async def screenshot(self) -> bytes:
        async with self._lock:
            if self._page is None:
                raise RuntimeError("No active Playwright browser session")
            return await self._page.screenshot(type="png")


def get_browser_manager() -> SharedBrowserManager:
    global _manager
    if _manager is None:
        _manager = SharedBrowserManager()
    return _manager
