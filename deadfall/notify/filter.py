from __future__ import annotations

_SEVERITY_ORDER = {
    "critical": 4,
    "high": 3,
    "medium": 2,
    "low": 1,
    "info": 0,
}


def _sev_rank(s: str) -> int:
    return _SEVERITY_ORDER.get(s.lower(), -1)


def matches_filter(event: dict, filter_config: dict) -> bool:
    sev = event.get("severity", "info").lower()

    if "severities" in filter_config:
        if sev not in [s.lower() for s in filter_config["severities"]]:
            return False

    if "min_severity" in filter_config:
        if _sev_rank(sev) < _sev_rank(filter_config["min_severity"]):
            return False

    if "vulnclasses" in filter_config:
        vc = event.get("vulnclass", event.get("vuln_class", "")).lower()
        allowed = [v.lower() for v in filter_config["vulnclasses"]]
        if vc not in allowed:
            return False

    if "exclude_statuses" in filter_config:
        status = event.get("status", "").lower()
        excluded = [s.lower() for s in filter_config["exclude_statuses"]]
        if status in excluded:
            return False

    return True


# Keep the legacy optional filters, then apply upstream's intersection and keyword filters.
_legacy_matches_filter = matches_filter


def matches_filter(event, filter_config):
    if not _legacy_matches_filter(event, filter_config):
        return False
    for key in ("task_ids", "asset_ids"):
        expected = {str(v) for v in filter_config.get(key, [])}
        actual = {str(v) for v in event.get(key, [])}
        if key == "task_ids" and event.get("task_id") is not None:
            actual.add(str(event["task_id"]))
        if expected and not expected.intersection(actual):
            return False
    value = str(event.get("vulnclass", "")).lower()
    include = filter_config.get("vulnclass_include", [])
    if include and not any(str(v).lower() in value for v in include):
        return False
    if any(str(v).lower() in value for v in filter_config.get("vulnclass_exclude", [])):
        return False
    return True
