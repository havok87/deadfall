"""Deterministic notification rendering and whole-item platform packing."""

from __future__ import annotations
from html import escape
import re

LIMITS = {"telegram": 4096, "wecom": 4096, "dingtalk": 20000, "feishu": 16000, "slack": 40000}


def one_line(value, maximum=0):
    value = " ".join(str(value or "").split())
    return value if maximum <= 0 or len(value) <= maximum else value[: max(0, maximum - 1)] + "…"


def asset_line(values, maximum=3):
    values = [
        one_line(v.get("domain") or v.get("url") or v.get("ip") or v.get("name") or v.get("id"))
        if isinstance(v, dict)
        else one_line(v)
        for v in values or []
    ]
    shown = values[:maximum] if maximum > 0 else values
    result = ", ".join(shown)
    if len(shown) < len(values):
        result += f" (+{len(values) - len(shown)} more)"
    return result


def render_text(finding, summary_max=120, assets_max=3):
    name = one_line(finding.get("name")) or one_line(finding.get("vulnclass")) or "(unnamed vulnerability)"
    parts = [f"[{str(finding.get('severity') or 'info').upper()}] {name}"]
    before = finding.get("from_status", finding.get("previous_status", ""))
    after = finding.get("to_status", finding.get("status", "") if before else "")
    if before or after:
        parts.append(f"Status change: {one_line(before)} → {one_line(after)}")
    if finding.get("vulnclass") and finding["vulnclass"] != name:
        parts.append("Type: " + one_line(finding["vulnclass"]))
    assets = asset_line(finding.get("assets") or finding.get("asset_names"), assets_max)
    if assets:
        parts.append("Assets: " + assets)
    if finding.get("summary"):
        parts.append("Summary: " + one_line(finding["summary"], summary_max))
    if finding.get("evidence"):
        parts.append("Evidence: " + one_line(finding["evidence"], summary_max))
    if finding.get("url") or finding.get("detail_url"):
        parts.append("View details: " + str(finding.get("url") or finding["detail_url"]))
    return "\n".join(parts)


def render_html(finding, summary_max=120, assets_max=3):
    return "<div>" + escape(render_text(finding, summary_max, assets_max)).replace("\n", "<br>") + "</div>"


def render_markdown(finding, summary_max=120, assets_max=3):
    return re.sub(r"([\\`*_{}\[\]()<>#+.!|~-])", r"\\\1", render_text(finding, summary_max, assets_max))


def pack_payload(kind, payload, summary_max=120, assets_max=3):
    """Return a new payload and the prefix count actually represented on wire."""
    payload = dict(payload)
    if payload.get("_packed_kind") == kind:
        return payload, payload["count"]
    # A single finding must not point back to the envelope receiving "items".
    items = payload.get("findings") or [dict(payload)]
    batch = bool(payload.get("findings"))
    cap = LIMITS.get(kind, 0)
    html_mode = kind == "telegram"
    markdown_mode = kind in ("dingtalk", "wecom", "feishu")
    encode = (
        (lambda s: escape(s, quote=False))
        if html_mode
        else (lambda s: re.sub(r"([\\`*_{}\[\]()<>#+.!|~-])", r"\\\1", s))
        if markdown_mode
        else (lambda s: s)
    )
    size = len if html_mode else (lambda s: len(s.encode("utf-8")))
    parts = []
    for item in items:
        raw = render_text(item, summary_max, assets_max) if batch or "text" not in payload else str(payload["text"])
        candidate = "\n\n".join([*parts, encode(raw)])
        if cap and size(candidate) > cap:
            if parts:
                break
            # Truncate before escaping so HTML entities can never be split.
            low, high = 0, len(raw)
            while low < high:
                mid = (low + high + 1) // 2
                if size(encode(raw[:mid] + "…")) <= cap:
                    low = mid
                else:
                    high = mid - 1
            parts.append(encode(raw[:low] + "…"))
            break
        parts.append(encode(raw))
    payload["text"] = "\n\n".join(parts)
    if kind == "email":
        payload["html"] = "<hr>".join(render_html(item, summary_max, assets_max) for item in items[: len(parts)])
    payload["count"] = len(parts)
    payload["_packed_kind"] = kind
    payload["batch"] = batch
    payload["items"] = items[: len(parts)]
    if batch:
        payload["findings"] = items[: len(parts)]
    return payload, len(parts)
