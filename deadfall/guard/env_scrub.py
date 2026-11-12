from __future__ import annotations

import re

_PATTERNS = [
    re.compile(r"(?i)(api[_-]?key|secret|token|password|credential|auth)\s*[:=]\s*\S+"),
    re.compile(r"(?i)bearer\s+[a-zA-Z0-9_\-\.]+"),
    re.compile(r"sk-[a-zA-Z0-9]{20,}"),
    re.compile(r"ghp_[a-zA-Z0-9]{36}"),
    re.compile(r"xox[bprs]-[a-zA-Z0-9\-]+"),
]

_REDACTED = "[REDACTED]"


def scrub(text: str) -> str:
    result = text
    for pat in _PATTERNS:
        result = pat.sub(_REDACTED, result)
    return result


def scrub_tool_output(tool_name: str, output: str) -> str:
    return scrub(output)


def scrub_env(env: dict[str, str]) -> dict[str, str]:
    sensitive_keys = {"api_key", "secret", "token", "password", "credential", "auth"}
    out = {}
    for k, v in env.items():
        lower = k.lower()
        if any(s in lower for s in sensitive_keys):
            out[k] = _REDACTED
        else:
            out[k] = v
    return out
