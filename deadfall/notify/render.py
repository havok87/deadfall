from __future__ import annotations

from html import escape

_SEVERITY_COLORS = {
    "critical": "#d32f2f",
    "high": "#f57c00",
    "medium": "#fbc02d",
    "low": "#388e3c",
    "info": "#1976d2",
}


def render_html(finding: dict) -> str:
    sev = finding.get("severity", "info").lower()
    color = _SEVERITY_COLORS.get(sev, "#757575")
    name = escape(str(finding.get("name", "Unknown")))
    summary = escape(str(finding.get("summary", "")))
    evidence = escape(str(finding.get("evidence", "")))
    return (
        f'<div style="border-left:4px solid {color};padding:8px 12px;margin:8px 0">'
        f'<span style="background:{color};color:#fff;padding:2px 6px;border-radius:3px;'
        f'font-size:12px;font-weight:bold">{escape(sev.upper())}</span> '
        f"<strong>{name}</strong>"
        f"<p>{summary}</p>" + (f"<pre>{evidence}</pre>" if evidence else "") + "</div>"
    )


def render_markdown(finding: dict) -> str:
    sev = finding.get("severity", "info").upper()
    name = finding.get("name", "Unknown")
    summary = finding.get("summary", "")
    evidence = finding.get("evidence", "")
    lines = [f"**[{sev}]** {name}", ""]
    if summary:
        lines.append(summary)
        lines.append("")
    if evidence:
        lines.append(f"```\n{evidence}\n```")
    return "\n".join(lines)


def render_text(finding: dict) -> str:
    sev = finding.get("severity", "info").upper()
    name = finding.get("name", "Unknown")
    summary = finding.get("summary", "")
    evidence = finding.get("evidence", "")
    parts = [f"[{sev}] {name}"]
    if summary:
        parts.append(summary)
    if evidence:
        parts.append(f"Evidence: {evidence}")
    return "\n".join(parts)
