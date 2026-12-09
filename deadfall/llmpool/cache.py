"""Worker cache-prefix boundary, Anthropic cache blocks, and MaaS provider cache affinity (PARITY-009, PARITY-011)."""

from __future__ import annotations

import hashlib
import os
from typing import Any

DYNAMIC_BOUNDARY = "\n<!-- DEADFALL_DYNAMIC_BOUNDARY -->\n"
CACHE_AFFINITY_MODES = ("off", "auto", "session", "task", "prefix")
CACHE_TTL_VALUES = ("", "5m", "1h")


def cache_prefix_enabled() -> bool:
    return any(
        os.environ.get(name, "").strip().lower() in ("1", "true", "on", "yes")
        for name in ("DEADFALL_CACHE_PREFIX", "ARTEX_CACHE_PREFIX")
    )


def split_system_prompt(system: str) -> tuple[str, str]:
    text = str(system or "")
    if DYNAMIC_BOUNDARY in text:
        static, dynamic = text.split(DYNAMIC_BOUNDARY, 1)
        return static, dynamic
    return text, ""


def strip_boundary(system: str) -> str:
    static, dynamic = split_system_prompt(system)
    if dynamic:
        return f"{static}\n\n{dynamic}" if static else dynamic
    return static


def join_system_prompt(static: str, dynamic: str, *, use_boundary: bool | None = None) -> str:
    static = (static or "").strip()
    dynamic = (dynamic or "").strip()
    if not dynamic:
        return static
    if not static:
        return dynamic
    flagged = cache_prefix_enabled() if use_boundary is None else use_boundary
    return f"{static}{DYNAMIC_BOUNDARY}{dynamic}" if flagged else f"{static}\n\n{dynamic}"


def anthropic_system_blocks(system: str, *, cache_ttl: str = "") -> str | list[dict[str, Any]]:
    """Convert a system prompt with DYNAMIC_BOUNDARY or cache_ttl into Anthropic cacheable blocks."""
    static, dynamic = split_system_prompt(system)
    ttl = cache_ttl if cache_ttl in ("5m", "1h") else ""
    if not dynamic and not ttl:
        return static
    cache_control: dict[str, Any] = {"type": "ephemeral"}
    if ttl:
        cache_control["ttl"] = ttl
    blocks: list[dict[str, Any]] = []
    if static:
        blocks.append({"type": "text", "text": static, "cache_control": cache_control})
    if dynamic:
        blocks.append({"type": "text", "text": dynamic})
    return blocks or ""


def compute_affinity_key(
    mode: str,
    *,
    session_id: str = "",
    task_id: int | None = None,
    system_static: str = "",
    model: str = "",
) -> str:
    mode = str(mode or "off").strip().lower()
    if mode not in CACHE_AFFINITY_MODES or mode == "off":
        return ""
    if mode == "session":
        return session_id or (f"task-{task_id}" if task_id else "")
    if mode == "task":
        return f"task-{task_id}" if task_id else session_id
    if mode == "prefix":
        digest = hashlib.sha256(f"{model}|{system_static}".encode("utf-8", "replace")).hexdigest()[:24]
        return f"pfx-{digest}"
    # auto
    if session_id:
        return session_id
    if task_id:
        return f"task-{task_id}"
    digest = hashlib.sha256(f"{model}|{system_static}".encode("utf-8", "replace")).hexdigest()[:24]
    return f"pfx-{digest}"


def affinity_headers(
    options: dict[str, Any],
    *,
    system: str = "",
    model: str = "",
    ctx: Any = None,
) -> dict[str, str]:
    mode = str(options.get("cache_affinity") or "off").strip().lower()
    if mode == "off" or mode not in CACHE_AFFINITY_MODES:
        return {}
    static, _ = split_system_prompt(system)
    key = compute_affinity_key(
        mode,
        session_id=getattr(ctx, "session_id", "") if ctx else "",
        task_id=getattr(ctx, "task_id", None) if ctx else None,
        system_static=static,
        model=model,
    )
    if not key:
        return {}
    header_name = (
        str(options.get("cache_affinity_header") or "").strip()
        or str(options.get("session_header_key") or "").strip()
        or "X-Session-Affinity"
    )
    if any(ord(c) < 32 or ord(c) == 127 for c in header_name):
        return {}
    return {header_name: key}
