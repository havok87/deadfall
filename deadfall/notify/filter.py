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
    if not isinstance(filter_config, dict):
        filter_config = {}
    wrong = any(key in filter_config and not isinstance(filter_config[key], str) for key in ("min_severity",))
    wrong = wrong or any(
        key in filter_config
        and (not isinstance(filter_config[key], list) or any(not isinstance(v, str) for v in filter_config[key]))
        for key in (
            "severities",
            "vulnclasses",
            "exclude_statuses",
            "vulnclass_include",
            "vulnclass_exclude",
            "broadcast_kinds",
        )
    )
    wrong = wrong or any(
        key in filter_config
        and (not isinstance(filter_config[key], list) or any(type(v) is not int for v in filter_config[key]))
        for key in ("task_ids", "asset_ids")
    )
    wrong = wrong or any(
        key in filter_config and type(filter_config[key]) is not bool
        for key in ("on_status_change", "on_finding", "on_broadcast")
    )
    if wrong:
        filter_config = {}
    event_kind = event.get("kind") or event.get("event") or ""
    if event_kind == "exploration_broadcast":
        if not filter_config.get("on_broadcast"):
            return False
        allowed_kinds = [str(v).strip().lower() for v in filter_config.get("broadcast_kinds", []) if str(v).strip()]
        if allowed_kinds and str(event.get("node_kind", "")).lower() not in allowed_kinds:
            return False
        for key in ("task_ids", "asset_ids"):
            expected = {str(v) for v in filter_config.get(key, [])}
            actual = {str(v) for v in event.get(key, [])}
            if key == "task_ids" and event.get("task_id") is not None:
                actual.add(str(event["task_id"]))
            if expected and not expected.intersection(actual):
                return False
        return True
    if event_kind == "finding_status_changed":
        if not filter_config.get("on_status_change"):
            return False
    elif filter_config.get("on_finding") is False:
        return False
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
    if include and not any(str(v).strip().lower() in value for v in include if str(v).strip()):
        return False
    if any(str(v).strip().lower() in value for v in filter_config.get("vulnclass_exclude", []) if str(v).strip()):
        return False
    return True
