"""Bounded per-peer login attempts and explicitly trusted proxy resolution."""
from __future__ import annotations

from collections import OrderedDict
from dataclasses import dataclass
import ipaddress
import math
import threading
import time

WINDOW = 60
MAX_ATTEMPTS = 10
MAX_BLOCK = 900
MAX_ENTRIES = 10000


@dataclass
class Entry:
    attempts: int = 0
    window_start: float = 0
    blocked_until: float = 0
    block: float = 0
    last_seen: float = 0


_attempts: OrderedDict[str, Entry] = OrderedDict()
_lock = threading.RLock()
_last_sweep = 0.0


def check_limit(ip: str) -> tuple[bool, int]:
    """Consume an attempt, including successful attempts; success then resets it."""
    global _last_sweep
    with _lock:
        now = time.time()
        if now < _last_sweep or now - _last_sweep >= WINDOW:
            for key, value in list(_attempts.items()):
                if now - value.last_seen >= MAX_BLOCK:
                    del _attempts[key]
            _last_sweep = now
        entry = _attempts.get(ip)
        if entry is None:
            if len(_attempts) >= MAX_ENTRIES:
                _attempts.popitem(last=False)
            entry = _attempts[ip] = Entry(window_start=now)
        entry.last_seen = now
        _attempts.move_to_end(ip)
        if now < entry.blocked_until:
            entry.block = min(entry.block * 2, MAX_BLOCK)
            entry.blocked_until = now + entry.block
            return False, math.ceil(entry.block)
        if now - entry.window_start >= WINDOW:
            entry.attempts, entry.window_start = 0, now
        if entry.attempts >= MAX_ATTEMPTS:
            entry.block = min(entry.block * 2 or WINDOW, MAX_BLOCK)
            entry.blocked_until = now + entry.block
            entry.attempts, entry.window_start = 0, now
            return False, math.ceil(entry.block)
        entry.attempts += 1
        return True, 0


def record_failure(ip: str) -> None:
    """Compatibility hook: the attempt is already counted by check_limit."""


def record_success(ip: str) -> None:
    with _lock:
        _attempts.pop(ip, None)


def parse_trusted_proxies(value: str):
    result = []
    for part in value.split(','):
        part = part.strip()
        if not part:
            continue
        if '%' in part:
            raise ValueError('trusted proxies cannot contain zone identifiers')
        if '/' not in part:
            address = ipaddress.ip_address(part)
            address = getattr(address, 'ipv4_mapped', None) or address
            part = str(address)
        result.append(ipaddress.ip_network(part, strict=False))
    return result


def client_ip(request, trusted=()):
    peer = request.client.host if request.client else 'unknown'

    def address(value):
        parsed = ipaddress.ip_address(value.strip())
        parsed = getattr(parsed, 'ipv4_mapped', None) or parsed
        return ipaddress.ip_address(str(parsed).split('%', 1)[0])

    def is_trusted(value):
        return any(value.version == net.version and value in net for net in trusted)

    try:
        current = address(peer)
    except ValueError:
        return peer
    if not is_trusted(current):
        return peer
    headers = ','.join(request.headers.getlist('x-forwarded-for'))
    for hop in reversed(headers.split(',')):
        try:
            current = address(hop)
        except ValueError:
            break
        if not is_trusted(current):
            break
    return str(current)
