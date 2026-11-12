from __future__ import annotations

import re

_REDACTED = "[REDACTED]"

_PATTERNS = [
    re.compile(r"(?i)(api[_-]?key|secret|token|password|credential|auth)\s*[:=]\s*\S+"),
    re.compile(r"(?i)bearer\s+[a-zA-Z0-9_\-\.]+"),
    re.compile(r"sk-[a-zA-Z0-9]{20,}"),
    re.compile(r"ghp_[a-zA-Z0-9]{36}"),
    re.compile(r"xox[bprs]-[a-zA-Z0-9\-]+"),
    re.compile(r"\b(?:(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\.){3}(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\b"),
    re.compile(r"\b[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}\b"),
    re.compile(r"(?i)passwd\s*[:=]\s*\S+"),
    re.compile(r"(?i)-----BEGIN\s[\w\s]+KEY-----[\s\S]*?-----END\s[\w\s]+KEY-----"),
    re.compile(r"eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}"),
]


def redact(text: str) -> str:
    result = text
    for pat in _PATTERNS:
        result = pat.sub(_REDACTED, result)
    return result
