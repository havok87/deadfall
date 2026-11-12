from __future__ import annotations

import re

_TARGET = re.compile(
    r"\bhttps?://\S+|\b[a-z0-9][a-z0-9-]{1,61}\.[a-z]{2,}(:[0-9]+)?(/\S*)?\b|"
    r"\b\d{1,3}(?:\.\d{1,3}){3}(?::\d+)?\b|\blocalhost:[0-9]+\b|"
    r"(?:^|\s)/[a-z0-9_-]+(?:/[a-z0-9_.-]+)+",
    re.IGNORECASE,
)


def validate_goal(goal: str) -> None:
    if "[targetless]" in goal:
        return
    if len(goal.strip().encode()) < 80:
        raise ValueError("goal is too short (min 80 chars): name the target and what counts as success")
    if not _TARGET.search(goal):
        raise ValueError("goal names no target: include a URL/host/IP/path, or [targetless] for analysis")
