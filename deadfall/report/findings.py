"""Portable finding reports with retained evidence and assessment context."""

from __future__ import annotations

import hashlib
import io
import json
import re
import zipfile
from datetime import datetime, timezone
from typing import Any

SEVERITY_RANK: dict[str, int] = {
    "critical": 1,
    "high": 2,
    "medium": 3,
    "low": 4,
    "info": 5,
}

POE_LABELS: dict[int, str] = {
    0: "None (0)",
    1: "Claim (1)",
    2: "Weak (2)",
    3: "Verified PoC (3)",
    4: "Full Impact (4)",
}


def _row_field(row: Any, key: str, default: Any = "") -> Any:
    if hasattr(row, "get"):
        return row.get(key, default)
    try:
        return row[key]
    except (KeyError, IndexError, TypeError):
        return getattr(row, key, default)


def severity_sort_key(row: Any) -> tuple[int, int]:
    """Return (severity_rank, -id) so critical..info sort first and unknown/empty last."""
    if isinstance(row, str):
        sev, ident = row, 0
    else:
        sev = _row_field(row, "severity", "")
        ident = _row_field(row, "id", 0)
    rank = SEVERITY_RANK.get(str(sev or "").strip().lower(), 99)
    try:
        neg_id = -int(ident or 0)
    except (TypeError, ValueError):
        neg_id = 0
    return (rank, neg_id)


def poe_label(level: Any) -> str:
    """Return human-readable Proof of Exploitation label for a POE level."""
    try:
        num = int(level) if level is not None and not isinstance(level, bool) else 0
    except (TypeError, ValueError):
        num = 0
    return POE_LABELS.get(num, f"Level {num} ({num})")


def markdown(f: dict[str, Any]) -> str:
    report_state = f.get("report_state") or "none"
    verification_status = f.get("verification_status") or "unverified"
    verification_note = str(f.get("verification_note") or "").strip()
    ver_line = f"Verification: {verification_status}"
    if verification_note:
        ver_line += f" — {verification_note}"
    parts = [
        f"# {f.get('name') or f.get('vulnclass') or 'Finding'}",
        f"Finding #{f['id']} · {f.get('severity') or 'unknown'} · {f.get('status') or 'pending'}",
        f"Report state: {report_state}",
        f"Task: {f.get('task_name') or f.get('task_id') or 'Unassigned'}\n\n{f.get('task_description') or ''}",
        f"Created: {f.get('created_at', '')}",
        ver_line,
        f"Proof strength: {poe_label(f.get('poe_level', 0))}",
    ]
    if (f.get("report_evidence_version") or 0) < (f.get("evidence_version") or 0):
        parts.append("Evidence changed after this report was written; reassessment is required.")
    if f.get("assets"):
        parts.append(
            "## Assets\n\n"
            + "\n".join(
                "- " + str(a.get("label") or a.get("url") or a.get("domain") or a.get("ip") or a["id"])
                for a in f["assets"]
            )
        )
    for key, title in [
        ("summary", "Summary"),
        ("evidence", "Evidence"),
        ("counterevidence", "Counterevidence"),
        ("confidence_rationale", "Confidence rationale"),
        ("report", "Report"),
    ]:
        if f.get(key):
            parts.append("## " + title + "\n\n" + f[key])
    if f.get("traffic_bindings"):
        lines = []
        for b in f["traffic_bindings"]:
            base = f"evidence/{f['id']}/{b['id']}/"
            lines.append(
                f"- Evidence #{b['id']} · {b['role']} · {b['method']} {b['url']} ({b['status']})\n"
                f"  {b['note']}\n  [Request]({base}request.http) · [Response]({base}response.http)"
            )
        parts.append("## Captured traffic\n\n" + "\n".join(lines))
    return "\n\n".join(parts) + "\n"


def filename(f: dict[str, Any]) -> str:
    stem = re.sub(r"[^\w. -]", "-", str(f.get("name") or f.get("vulnclass") or "")).strip(" .-") or "finding"
    while len(stem.encode()) > 120:
        stem = stem[:-1]
    return f"{f['id']}-{stem}.md"


async def prepare(found, data_dir, *, with_bodies: bool = False):
    from deadfall.db.connection import pool
    from deadfall.db.records import decoded
    from deadfall.evidence.collector import EVIDENCE_LOCK_KEY
    from deadfall.evidence.store import EvidenceStore
    from deadfall.server.finding_views import dto

    ordered = sorted(found, key=severity_sort_key)
    result, bodies = [], {}
    # GC uses this transaction lock; copy all immutable bytes before releasing it.
    async with pool().acquire() as conn, conn.transaction():
        await conn.execute("SELECT pg_advisory_xact_lock($1)", EVIDENCE_LOCK_KEY)
        for row in ordered:
            f = await dto(row, True)
            bindings = await conn.fetch(
                "SELECT b.*,s.source_traffic_id,s.captured_at,s.url,s.method,s.status,s.content_type,"
                "s.req_head,s.resp_head,s.req_hash,s.resp_hash,s.req_len,s.resp_len "
                "FROM finding_traffic_bindings b JOIN traffic_evidence_snapshots s ON s.id=b.snapshot_id "
                "WHERE b.finding_id=$1 ORDER BY b.position,b.id",
                row["id"],
            )
            f["traffic_bindings"] = [decoded(b) for b in bindings]
            if with_bodies:
                store = EvidenceStore(data_dir)
                for b in bindings:
                    for side in ("req", "resp"):
                        body = await store.get_blob(b[side + "_hash"])
                        if body is None or len(body) != b[side + "_len"]:
                            raise ValueError("captured evidence is missing or truncated")
                        bodies[(b["id"], side)] = body
            result.append(f)
    return result, bodies


def evidence_zip(found, bodies) -> bytes:
    out = io.BytesIO()
    findings_manifest = []
    with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as archive:
        for f in found:
            md_path = filename(f)
            md_bytes = markdown(f).encode("utf-8")
            archive.writestr(md_path, md_bytes)
            binding_entries = []
            for b in f.get("traffic_bindings") or []:
                base = f"evidence/{f['id']}/{b['id']}/"
                manifest_path = base + "manifest.json"
                archive.writestr(manifest_path, json.dumps(b, default=str, indent=2))
                for side, label in [("req", "request"), ("resp", "response")]:
                    body = bodies[(b["id"], side)]
                    archive.writestr(base + label + ".bin", body)
                    head = (b.get(side + "_head") or "").rstrip("\r\n").encode("utf-8")
                    archive.writestr(base + label + ".http", head + b"\n\n" + body)
                binding_entries.append(
                    {
                        "binding_id": b["id"],
                        "manifest_path": manifest_path,
                        "req_hash": b.get("req_hash", ""),
                        "resp_hash": b.get("resp_hash", ""),
                        "req_len": int(b.get("req_len") or 0),
                        "resp_len": int(b.get("resp_len") or 0),
                    }
                )
            findings_manifest.append(
                {
                    "id": f["id"],
                    "name": f.get("name") or f.get("vulnclass") or "",
                    "severity": f.get("severity") or "",
                    "status": f.get("status") or "",
                    "report_state": f.get("report_state") or "none",
                    "verification_status": f.get("verification_status") or "unverified",
                    "poe_level": int(f.get("poe_level") or 0),
                    "markdown_path": md_path,
                    "markdown_sha256": hashlib.sha256(md_bytes).hexdigest(),
                    "bindings": binding_entries,
                }
            )
        root_manifest = {
            "format_version": 1,
            "generated_at": datetime.now(timezone.utc).isoformat(),
            "findings": findings_manifest,
        }
        archive.writestr("manifest.json", json.dumps(root_manifest, default=str, indent=2))
    content = out.getvalue()
    with zipfile.ZipFile(io.BytesIO(content)) as archive:
        if archive.testzip() is not None:
            raise ValueError("export archive integrity failure")
    return content
