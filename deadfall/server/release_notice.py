"""Opt-in DEADFALL release metadata. Never installs updates."""

from __future__ import annotations

import asyncio
import os
import re
import time

import httpx

from deadfall import __version__

_cache: dict[str, tuple[float, dict[str, str]]] = {}
_lock = asyncio.Lock()


def release_payload(data: object, repository: str, current: str = __version__) -> dict[str, str]:
    """Only stable numeric versions and the configured repository's release URLs."""
    if not isinstance(data, dict) or data.get("draft") or data.get("prerelease"):
        return {}
    tag = data.get("tag_name", "")
    match = re.fullmatch(r"v?(\d+)\.(\d+)\.(\d+)", str(tag))
    installed = re.fullmatch(r"v?(\d+)\.(\d+)\.(\d+)", current)
    if not match or not installed or tuple(map(int, match.groups())) <= tuple(map(int, installed.groups())):
        return {}
    # Construct the link from validated components, never trust an arbitrary API URL.
    return {"latest_version": tag, "release_url": f"https://github.com/{repository}/releases/tag/{tag}"}


async def latest_release() -> dict[str, str]:
    if os.getenv("DEADFALL_UPDATE_CHECK", "").strip().lower() not in ("1", "true", "yes", "on"):
        return {}
    repository = os.getenv("DEADFALL_RELEASE_REPOSITORY", "").strip()
    if (
        not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]*/[A-Za-z0-9][A-Za-z0-9_.-]*", repository)
        or repository.lower() == "baarai/artex"
    ):
        return {}
    async with _lock:
        cached = _cache.get(repository)
        if cached and time.monotonic() - cached[0] < 3600:
            return dict(cached[1])
        result = {}
        try:
            async with httpx.AsyncClient(timeout=3, follow_redirects=False, trust_env=False) as client:
                response = await client.get(
                    f"https://api.github.com/repos/{repository}/releases/latest",
                    headers={"Accept": "application/vnd.github+json", "User-Agent": f"DEADFALL/{__version__}"},
                )
                response.raise_for_status()
                result = release_payload(response.json(), repository)
        except (httpx.HTTPError, ValueError):
            pass
        _cache[repository] = (time.monotonic(), result)
        return dict(result)
