"""Deterministic finding fingerprint deduplication and advisory LLM duplicate checking."""

from __future__ import annotations

import asyncio
import hashlib
import json
import logging
import re
from typing import Any
from urllib.parse import urlsplit

log = logging.getLogger("deadfall.agent.finding_dedup")

_URL_RE = re.compile(r"https?://[^\s'\"<>)\]}]+")
_NON_ALNUM = re.compile(r"[^a-z0-9]+")
_NUM_SEG = re.compile(r"/\d+(?=/|$)")
_UUID_SEG = re.compile(r"/[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}(?=/|$)", re.I)


def _normalize_token(text: str) -> str:
    return _NON_ALNUM.sub(" ", str(text or "").lower()).strip()


def _canonical_locator(raw_url: str) -> str | None:
    try:
        parts = urlsplit((raw_url or "").strip().rstrip(".,;:'\")]}>"))
        port = parts.port
    except ValueError:
        return None
    host = (parts.hostname or "").lower()
    if not host:
        return None
    scheme = parts.scheme.lower()
    if port is not None and ((scheme == "http" and port == 80) or (scheme == "https" and port == 443)):
        port = None
    path = parts.path or "/"
    path = _UUID_SEG.sub("/{id}", path)
    path = _NUM_SEG.sub("/{id}", path)
    path = path.rstrip("/") or "/"
    netloc = f"{host}:{port}" if port is not None else host
    return f"{netloc}{path}"


def extract_locators(text: str) -> list[str]:
    seen: list[str] = []
    for raw in _URL_RE.findall(text or ""):
        loc = _canonical_locator(raw)
        if loc and loc not in seen:
            seen.append(loc)
    return sorted(seen)


def finding_fingerprint(
    vulnclass: str,
    name: str,
    evidence: str,
    summary: str = "",
    asset_ids: list[int] | None = None,
) -> str:
    """Compute a deterministic dedup fingerprint for a finding.

    Combines normalized vulnerability class, canonical target locators (or
    anchored asset IDs), and normalized title tokens so reworded evidence for
    the same bug on the same endpoint collapses reliably.
    """
    norm_class = _normalize_token(vulnclass) or "unknown"
    locators = extract_locators(f"{evidence}\n{summary}\n{name}")
    if locators:
        scope_key = "urls:" + ",".join(locators[:5])
    elif asset_ids:
        scope_key = "assets:" + ",".join(str(int(a)) for a in sorted(set(asset_ids)))
    else:
        scope_key = "title:" + _normalize_token(name)
    title_core = " ".join(sorted(set(_normalize_token(name).split()))[:8])
    raw = f"{norm_class}|{scope_key}|{title_core}"
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:32]


def candidate_duplicates(
    candidate: dict[str, Any],
    existing: list[dict[str, Any]],
    *,
    limit: int = 8,
) -> list[dict[str, Any]]:
    """Pre-filter existing findings that plausibly overlap with candidate."""
    cand_class = _normalize_token(candidate.get("vulnclass", ""))
    cand_assets = {int(a) for a in (candidate.get("asset_ids") or []) if str(a).isdigit()}
    cand_hosts = {
        loc.split("/", 1)[0]
        for loc in extract_locators(
            f"{candidate.get('evidence', '')}\n{candidate.get('summary', '')}\n{candidate.get('name', '')}"
        )
    }
    matches: list[dict[str, Any]] = []
    for row in existing:
        row_class = _normalize_token(row.get("vulnclass", ""))
        row_assets = set()
        raw_assets = row.get("asset_ids")
        if isinstance(raw_assets, str):
            try:
                raw_assets = json.loads(raw_assets)
            except ValueError:
                raw_assets = []
        for a in raw_assets or []:
            if str(a).isdigit():
                row_assets.add(int(a))
        row_hosts = {
            loc.split("/", 1)[0]
            for loc in extract_locators(f"{row.get('evidence', '')}\n{row.get('summary', '')}\n{row.get('name', '')}")
        }
        same_class = bool(cand_class and row_class and (cand_class == row_class or cand_class in row_class or row_class in cand_class))
        shared_target = bool(cand_assets & row_assets) or bool(cand_hosts & row_hosts)
        if same_class or shared_target:
            matches.append(row)
        if len(matches) >= limit:
            break
    return matches


async def advisory_duplicate_check(
    model_pool: Any,
    candidate: dict[str, Any],
    existing: list[dict[str, Any]],
    *,
    timeout_seconds: float = 12.0,
) -> dict[str, Any] | None:
    """Advisory model check for semantic duplicates on report_finding.

    Never raises or blocks finding persistence; returns None on no overlap,
    unavailability, or parse failure.
    """
    if model_pool is None or not existing:
        return None
    shortlist = candidate_duplicates(candidate, existing)
    if not shortlist:
        return None
    prompt = json.dumps(
        {
            "candidate": {
                "vulnclass": candidate.get("vulnclass", ""),
                "name": candidate.get("name", ""),
                "severity": candidate.get("severity", ""),
                "summary": str(candidate.get("summary", ""))[:400],
                "evidence": str(candidate.get("evidence", ""))[:600],
            },
            "existing": [
                {
                    "id": r.get("id"),
                    "vulnclass": r.get("vulnclass", ""),
                    "name": r.get("name", ""),
                    "severity": r.get("severity", ""),
                    "summary": str(r.get("summary", ""))[:300],
                }
                for r in shortlist
            ],
        },
        ensure_ascii=False,
    )
    system = (
        "You compare a newly reported security finding against existing findings in the same task. "
        "Reply ONLY with a JSON object: "
        '{"likely_duplicate": true|false, "duplicate_of_id": <int or null>, "reason": "<short reason>"}. '
        "Mark likely_duplicate=true only if it describes the exact same root cause on the same endpoint/asset."
    )
    try:
        chunks: list[str] = []
        async with asyncio.timeout(timeout_seconds):
            async for chunk in model_pool.complete(
                [{"role": "user", "content": prompt}],
                system=system,
                tools=None,
                max_tokens=200,
                temperature=0.0,
            ):
                if getattr(chunk, "delta_text", ""):
                    chunks.append(chunk.delta_text)
        raw = "".join(chunks).strip()
        start = raw.find("{")
        end = raw.rfind("}")
        if start < 0 or end <= start:
            return None
        parsed = json.loads(raw[start : end + 1])
        if not isinstance(parsed, dict) or not parsed.get("likely_duplicate"):
            return None
        dup_id = parsed.get("duplicate_of_id")
        valid_ids = {r.get("id") for r in shortlist}
        if dup_id not in valid_ids:
            dup_id = shortlist[0].get("id")
        return {
            "likely_duplicate": True,
            "duplicate_of_id": dup_id,
            "reason": str(parsed.get("reason", ""))[:300],
        }
    except Exception:
        log.debug("advisory duplicate check skipped", exc_info=True)
        return None
