from __future__ import annotations

import time
from collections import defaultdict

_attempts: dict[str, list[float]] = defaultdict(list)
_WINDOW = 300


def _cleanup(ip: str) -> None:
    cutoff = time.time() - _WINDOW
    _attempts[ip] = [t for t in _attempts[ip] if t > cutoff]


def check_limit(ip: str) -> tuple[bool, int]:
    _cleanup(ip)
    count = len(_attempts[ip])
    if count >= 20:
        return False, 1800
    if count >= 10:
        return False, 300
    if count >= 5:
        return False, 30
    return True, 0


def record_failure(ip: str) -> None:
    _attempts[ip].append(time.time())


def record_success(ip: str) -> None:
    _attempts.pop(ip, None)
