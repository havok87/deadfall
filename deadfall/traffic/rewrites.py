"""Declarative capture-proxy rewrite rules and TTL-cached DB loader."""

from __future__ import annotations

import fnmatch
import re
import time
from typing import Any
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

REWRITE_ACTIONS = frozenset(
    {
        "set_header",
        "add_header",
        "remove_header",
        "replace_header",
        "replace_body",
        "replace_url",
        "set_query_param",
        "remove_query_param",
    }
)
REWRITE_PHASES = frozenset({"request", "response", "both"})

_HEADER_ACTIONS = frozenset({"set_header", "add_header", "remove_header", "replace_header"})
_QUERY_ACTIONS = frozenset({"set_query_param", "remove_query_param"})
_REGEX_REPLACE_ACTIONS = frozenset({"replace_header", "replace_body", "replace_url"})

_CACHE_TTL_SECONDS = 5.0
_cached_rules: list[dict[str, Any]] = []
_cached_at: float = 0.0


def invalidate_rewrite_cache() -> None:
    """Clear the in-process rewrite rule cache."""
    global _cached_rules, _cached_at
    _cached_rules = []
    _cached_at = 0.0


def get_cached_rewrite_rules() -> list[dict[str, Any]]:
    """Return the most recently cached active rewrite rules synchronously."""
    return list(_cached_rules)


async def load_enabled_rewrite_rules() -> list[dict[str, Any]]:
    """Load enabled rewrite rules from PostgreSQL with a 5s in-process TTL cache."""
    global _cached_rules, _cached_at
    now = time.monotonic()
    if _cached_at and (now - _cached_at) < _CACHE_TTL_SECONDS:
        return list(_cached_rules)
    try:
        from deadfall.db.connection import pool

        rows = await pool().fetch(
            "SELECT * FROM traffic_rewrite_rules WHERE enabled = TRUE ORDER BY priority ASC, id ASC"
        )
        rules = [dict(r) for r in rows]
    except Exception:
        return []
    _cached_rules = rules
    _cached_at = now
    return list(rules)


def _compile_match_regex(pattern: str, label: str) -> re.Pattern[str]:
    try:
        return re.compile(pattern)
    except re.error as exc:
        raise ValueError(f"invalid regex in {label}: {exc}") from exc


def validate_rewrite_rule(data: dict[str, Any]) -> dict[str, Any]:
    """Validate and normalize a declarative rewrite rule payload."""
    if not isinstance(data, dict):
        raise ValueError("rewrite rule must be a JSON object")

    name = str(data.get("name") or "").strip()
    if not name or len(name) > 200:
        raise ValueError("name is required and must be at most 200 characters")

    enabled_raw = data.get("enabled", True)
    if not isinstance(enabled_raw, bool):
        raise ValueError("enabled must be a boolean")

    priority_raw = data.get("priority", 100)
    if isinstance(priority_raw, bool):
        raise ValueError("priority must be an integer")
    try:
        priority = int(priority_raw)
    except (TypeError, ValueError) as exc:
        raise ValueError("priority must be an integer") from exc

    phase = str(data.get("phase") or "request").strip().lower()
    if phase not in REWRITE_PHASES:
        raise ValueError(f"phase must be one of: {', '.join(sorted(REWRITE_PHASES))}")

    action = str(data.get("action") or "").strip().lower()
    if action not in REWRITE_ACTIONS:
        raise ValueError(f"action must be one of: {', '.join(sorted(REWRITE_ACTIONS))}")

    match_host = str(data.get("match_host") or "").strip()
    match_path = str(data.get("match_path") or "").strip()
    match_method = str(data.get("match_method") or "").strip().upper()
    target = str(data.get("target") or "").strip()
    value = str(data.get("value") if data.get("value") is not None else "")
    replace_with = str(data.get("replace_with") if data.get("replace_with") is not None else "")
    note = str(data.get("note") or "")

    if match_host.startswith("re:"):
        _compile_match_regex(match_host[3:], "match_host")
    if match_path.startswith("re:"):
        _compile_match_regex(match_path[3:], "match_path")
    elif match_path.startswith("^") or any(ch in match_path for ch in "[]()+|"):
        _compile_match_regex(match_path, "match_path")

    if action in _HEADER_ACTIONS:
        if not target or any(ch in target for ch in "\r\n:") or any(ch.isspace() for ch in target):
            raise ValueError("header actions require a valid header name in target")
        if action in ("set_header", "add_header") and ("\r" in value or "\n" in value):
            raise ValueError("header value cannot contain CR or LF")
        if action == "replace_header":
            if not value:
                raise ValueError("replace_header requires a regex pattern in value")
            _compile_match_regex(value, "value")
            if "\r" in replace_with or "\n" in replace_with:
                raise ValueError("replace_with cannot contain CR or LF")
    elif action in _QUERY_ACTIONS:
        if not target:
            raise ValueError("query parameter actions require a parameter name in target")
    elif action in ("replace_body", "replace_url"):
        pattern = value if value else target
        if not pattern:
            raise ValueError(f"{action} requires a regex pattern in value or target")
        _compile_match_regex(pattern, "value" if value else "target")
        if action == "replace_url" and ("\r" in replace_with or "\n" in replace_with):
            raise ValueError("replace_with cannot contain CR or LF")

    return {
        "name": name,
        "enabled": enabled_raw,
        "priority": priority,
        "phase": phase,
        "match_host": match_host,
        "match_path": match_path,
        "match_method": match_method,
        "action": action,
        "target": target,
        "value": value,
        "replace_with": replace_with,
        "note": note,
    }


def _match_host(pattern: str, host: str) -> bool:
    if not pattern:
        return True
    h = (host or "").strip().lower().rstrip(".")
    p = pattern.strip()
    if p.startswith("re:"):
        return bool(re.search(p[3:], h, re.IGNORECASE))
    pl = p.lower().rstrip(".")
    if "*" in pl:
        return fnmatch.fnmatchcase(h, pl)
    if pl.startswith("."):
        base = pl.lstrip(".")
        return h == base or h.endswith("." + base)
    return h == pl


def _match_path(pattern: str, path: str) -> bool:
    if not pattern:
        return True
    p = pattern.strip()
    actual = path or "/"
    if p.startswith("re:"):
        return bool(re.search(p[3:], actual))
    if p.startswith("^") or any(ch in p for ch in "[]()+|"):
        return bool(re.search(p, actual))
    if "*" in p:
        return fnmatch.fnmatchcase(actual, p)
    return actual.startswith(p)


def _rule_matches(rule: dict[str, Any], *, host: str, path: str, method: str) -> bool:
    if rule.get("enabled") is False:
        return False
    req_method = (method or "").strip().upper()
    rule_method = (rule.get("match_method") or "").strip().upper()
    if rule_method and rule_method != req_method:
        return False
    if not _match_host(rule.get("match_host") or "", host):
        return False
    if not _match_path(rule.get("match_path") or "", path):
        return False
    return True


def _apply_header_action(
    headers: list[tuple[str, str]],
    action: str,
    target: str,
    value: str,
    replace_with: str,
) -> tuple[list[tuple[str, str]], bool]:
    target_lower = target.lower()
    if action == "set_header":
        kept = [(k, v) for k, v in headers if k.lower() != target_lower]
        updated = kept + [(target, value)]
        changed = [v for k, v in headers if k.lower() == target_lower] != [value]
        return updated, changed
    if action == "add_header":
        return list(headers) + [(target, value)], True
    if action == "remove_header":
        updated = [(k, v) for k, v in headers if k.lower() != target_lower]
        return updated, len(updated) != len(headers)
    if action == "replace_header":
        rx = re.compile(value)
        updated: list[tuple[str, str]] = []
        changed = False
        for k, v in headers:
            if k.lower() == target_lower:
                nv, count = rx.subn(replace_with, v)
                if count > 0 and nv != v:
                    changed = True
                updated.append((k, nv))
            else:
                updated.append((k, v))
        return updated, changed
    return list(headers), False


def _apply_body_replace(body: bytes, pattern: str, replace_with: str) -> tuple[bytes, bool]:
    text = body.decode("utf-8", errors="replace")
    new_text, count = re.subn(pattern, replace_with, text)
    if count == 0 or new_text == text:
        return body, False
    return new_text.encode("utf-8"), True


def _provenance(rule: dict[str, Any], phase: str) -> dict[str, Any]:
    action = rule.get("action", "")
    target = rule.get("target") or rule.get("value") or ""
    return {
        "source": "rewrite_rule",
        "rule_id": rule.get("id"),
        "name": rule.get("name", ""),
        "phase": phase,
        "action": action,
        "target": target,
        "detail": f"{action} {target}".strip(),
    }


def _sorted_rules(rules: list[dict[str, Any]]) -> list[dict[str, Any]]:
    return sorted(
        rules,
        key=lambda r: (int(r.get("priority", 100)), int(r.get("id") or 0)),
    )


def apply_request_rules(
    rules: list[dict[str, Any]],
    *,
    method: str,
    url: str,
    headers: list[tuple[str, str]],
    body: bytes,
) -> tuple[str, str, list[tuple[str, str]], bytes, list[dict[str, Any]]]:
    """Apply matching request-phase rewrite rules in priority order."""
    cur_method = method
    cur_url = url
    cur_headers: list[tuple[str, str]] = [(str(k), str(v)) for k, v in headers]
    cur_body = bytes(body)
    applied: list[dict[str, Any]] = []

    for rule in _sorted_rules(rules):
        if (rule.get("phase") or "request").lower() not in ("request", "both"):
            continue
        parsed = urlsplit(cur_url)
        host = (parsed.hostname or "").lower()
        path = (parsed.path or "/") + (f"?{parsed.query}" if parsed.query else "")
        if not _rule_matches(rule, host=host, path=path, method=cur_method):
            continue

        action = (rule.get("action") or "").lower()
        target = rule.get("target") or ""
        value = rule.get("value") or ""
        replace_with = rule.get("replace_with") or ""
        changed = False

        if action in _HEADER_ACTIONS:
            cur_headers, changed = _apply_header_action(cur_headers, action, target, value, replace_with)
        elif action == "replace_body":
            pattern = value if value else target
            if pattern:
                cur_body, changed = _apply_body_replace(cur_body, pattern, replace_with)
        elif action == "replace_url":
            pattern = value if value else target
            if pattern:
                new_url, count = re.subn(pattern, replace_with, cur_url)
                if count > 0 and new_url != cur_url:
                    cur_url = new_url
                    changed = True
        elif action == "set_query_param":
            if target:
                pairs = [(k, v) for k, v in parse_qsl(parsed.query, keep_blank_values=True) if k != target]
                pairs.append((target, value))
                new_query = urlencode(pairs)
                new_url = urlunsplit(parsed._replace(query=new_query))
                if new_url != cur_url:
                    cur_url = new_url
                    changed = True
        elif action == "remove_query_param":
            if target:
                orig_pairs = parse_qsl(parsed.query, keep_blank_values=True)
                kept_pairs = [(k, v) for k, v in orig_pairs if k != target]
                if len(kept_pairs) != len(orig_pairs):
                    new_url = urlunsplit(parsed._replace(query=urlencode(kept_pairs)))
                    cur_url = new_url
                    changed = True

        if changed:
            applied.append(_provenance(rule, "request"))

    return cur_method, cur_url, cur_headers, cur_body, applied


def apply_response_rules(
    rules: list[dict[str, Any]],
    *,
    host: str,
    path: str,
    method: str,
    status: int,
    headers: list[tuple[str, str]],
    body: bytes,
) -> tuple[int, list[tuple[str, str]], bytes, list[dict[str, Any]]]:
    """Apply matching response-phase rewrite rules in priority order."""
    cur_status = int(status)
    cur_headers: list[tuple[str, str]] = [(str(k), str(v)) for k, v in headers]
    cur_body = bytes(body)
    applied: list[dict[str, Any]] = []

    for rule in _sorted_rules(rules):
        if (rule.get("phase") or "request").lower() not in ("response", "both"):
            continue
        if not _rule_matches(rule, host=host, path=path, method=method):
            continue

        action = (rule.get("action") or "").lower()
        target = rule.get("target") or ""
        value = rule.get("value") or ""
        replace_with = rule.get("replace_with") or ""
        changed = False

        if action in _HEADER_ACTIONS:
            cur_headers, changed = _apply_header_action(cur_headers, action, target, value, replace_with)
        elif action == "replace_body":
            pattern = value if value else target
            if pattern:
                cur_body, changed = _apply_body_replace(cur_body, pattern, replace_with)

        if changed:
            applied.append(_provenance(rule, "response"))

    return cur_status, cur_headers, cur_body, applied
