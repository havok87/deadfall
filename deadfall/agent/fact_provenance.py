"""Declared evidence source is separate from the server-owned writer identity.

Includes server-side verification tying observed facts to recorded tool
activity or proxy captures so self-authored text cannot prove a goal.
"""

from __future__ import annotations

import re
from typing import Any

SOURCES = ("target_response", "tool_output", "third_party_intel", "operator_input", "inference")
_DISMISSED_FINDING_STATUSES = frozenset({"false_positive", "duplicate", "ignored"})
_SELF_AUTHORED_CMD_RE = re.compile(
    r"^\s*(?:echo|printf|cat\s*<<|python[0-9.]*\s+-c\s+['\"]print\b)",
    re.IGNORECASE,
)


def normalize_source(value=""):
    if not isinstance(value, str):
        raise ValueError("fact source must be a string: " + ", ".join(SOURCES))
    source = value.strip().lower() or "inference"
    if source not in SOURCES:
        raise ValueError(f"source {value!r} is not valid; use " + ", ".join(SOURCES))
    return source


def _extract_quote_anchors(evidence: str, summary: str) -> list[str]:
    """Extract meaningful substrings (>=8 chars) that should appear in tool/traffic output."""
    anchors: list[str] = []
    for text in (evidence or "", summary or ""):
        for quoted in re.findall(r"`([^`]{8,240})`", text):
            anchors.append(quoted.strip())
        for line in text.splitlines():
            stripped = line.strip()
            if len(stripped) >= 12 and stripped not in anchors:
                anchors.append(stripped[:160])
    return anchors[:6]


def is_self_authored_command(command: str) -> bool:
    """True when a shell command simply prints/echoes agent-authored text."""
    cmd = (command or "").strip()
    if not cmd:
        return False
    # Pipes into real target tools (e.g. printf ... | alterx) are not self-authored.
    if "|" in cmd:
        return False
    return bool(_SELF_AUTHORED_CMD_RE.match(cmd))


async def verify_fact_evidence(
    conn,
    *,
    exploration_id: int,
    task_id: int | None,
    source: str,
    confidence: str,
    evidence: str = "",
    summary: str = "",
    intent_id: int | None = None,
    traffic_refs: list[dict[str, Any]] | None = None,
    activity_ids: list[int] | None = None,
) -> dict[str, Any]:
    """Verify claimed tool/traffic evidence against recorded platform artifacts.

    Returns provenance metadata dict with keys:
      - ``evidence_verified`` (bool | None)
      - ``provenance_tier`` (str: traffic_capture | tool_activity | operator | unverified | inferred)
      - ``confidence`` (normalized confidence: upgrades verified tool_output to 'observed';
        downgrades unverified observed claims to 'inferred')
      - ``verified_activity_ids`` (list[int])
      - ``verified_traffic_ids`` (list[str])
    """
    norm_source = normalize_source(source)
    norm_conf = str(confidence or "").strip().lower() or ("observed" if norm_source == "operator_input" else "inferred")
    if norm_source == "operator_input":
        return {
            "evidence_verified": True,
            "provenance_tier": "operator",
            "confidence": norm_conf or "observed",
            "verified_activity_ids": [],
            "verified_traffic_ids": [],
        }
    if norm_source in ("inference", "third_party_intel"):
        return {
            "evidence_verified": None,
            "provenance_tier": "inferred",
            "confidence": "inferred",
            "verified_activity_ids": [],
            "verified_traffic_ids": [],
        }

    verified_traffic_ids: list[str] = []
    if traffic_refs:
        try:
            from deadfall.server.routes_traffic import _get_store

            store = _get_store()
            for ref in traffic_refs:
                tid_str = str(ref.get("traffic_id") or "").strip()
                if not tid_str:
                    continue
                row = await store.get(tid_str)
                if row is not None and (task_id is None or row.get("task_id") in (None, task_id, str(task_id))):
                    verified_traffic_ids.append(tid_str)
        except Exception:
            pass
    if verified_traffic_ids:
        return {
            "evidence_verified": True,
            "provenance_tier": "traffic_capture",
            "confidence": "observed" if norm_source == "tool_output" else norm_conf,
            "verified_activity_ids": [],
            "verified_traffic_ids": verified_traffic_ids,
        }

    anchors = _extract_quote_anchors(evidence, summary)
    verified_activity_ids: list[int] = []
    if conn is not None and (activity_ids or anchors):
        if activity_ids:
            rows = await conn.fetch(
                "SELECT id, kind, summary, detail FROM activity "
                "WHERE exploration_id=$1 AND id=ANY($2::bigint[]) AND kind IN ('tool_result','tool_call','command','result') "
                "ORDER BY id DESC LIMIT 20",
                exploration_id,
                [int(a) for a in activity_ids if str(a).isdigit()],
            )
        elif intent_id:
            rows = await conn.fetch(
                "SELECT id, kind, summary, detail FROM activity "
                "WHERE exploration_id=$1 AND node_id=$2 AND kind IN ('tool_result','command') "
                "ORDER BY id DESC LIMIT 40",
                exploration_id,
                int(intent_id),
            )
        else:
            rows = await conn.fetch(
                "SELECT id, kind, summary, detail FROM activity "
                "WHERE exploration_id=$1 AND kind IN ('tool_result','command') "
                "ORDER BY id DESC LIMIT 40",
                exploration_id,
            )
        for row in rows:
            detail = str(row["detail"] or "")
            row_summary = str(row["summary"] or "")
            if row["kind"] == "command" and is_self_authored_command(detail or row_summary):
                continue
            blob = detail + "\n" + row_summary
            if not anchors or any(anchor in blob for anchor in anchors):
                verified_activity_ids.append(int(row["id"]))
                if len(verified_activity_ids) >= 5:
                    break

    if verified_activity_ids:
        return {
            "evidence_verified": True,
            "provenance_tier": "tool_activity",
            # Verified tool_output facts are labeled observed so they can prove a goal (#1098).
            "confidence": "observed" if norm_source == "tool_output" else norm_conf,
            "verified_activity_ids": verified_activity_ids,
            "verified_traffic_ids": [],
        }

    # Explicit observed tool_output with no matching recorded artifact stays unverified.
    downgraded = "inferred" if (norm_conf == "observed" and norm_source == "tool_output" and anchors) else norm_conf
    return {
        "evidence_verified": False if (norm_source == "tool_output" and anchors) else None,
        "provenance_tier": "unverified",
        "confidence": downgraded,
        "verified_activity_ids": [],
        "verified_traffic_ids": [],
    }


def validate_proof(evidence):
    kind = evidence.get("kind")
    if kind == "finding":
        status = str(evidence.get("status", "")).strip().lower()
        if status in _DISMISSED_FINDING_STATUSES:
            raise ValueError(f"Finding with status {status!r} cannot prove a goal; the goal stays open")
        return
    if kind != "fact":
        return
    if str(evidence.get("confidence", "")).strip().lower() != "observed":
        raise ValueError("Only an observed fact or a finding can prove a goal; the goal stays open")
    source = normalize_source(evidence.get("source", ""))
    if source == "target_response":
        raise ValueError('Fact source "target_response" is not authoritative; the goal stays open')
    if source == "inference":
        raise ValueError('Fact source "inference" is not authoritative; the goal stays open')
    if evidence.get("evidence_verified") is False:
        raise ValueError("Fact evidence was not verified against recorded tool output or traffic captures; the goal stays open")
