from __future__ import annotations

import json
import logging
import re
import time
from urllib.parse import urlsplit, urlunsplit

from deadfall.db.connection import pool

log = logging.getLogger("deadfall.agent.finding_recorder")

_AUTO_BIND_SKEW_SECONDS = 300
_AUTO_BIND_LIMIT = 2
_URL_RE = re.compile(r"https?://[^\s'\"<>)\]}]+")


def _normalize_url(raw):
    try:
        parts = urlsplit((raw or "").strip())
        port = parts.port
    except ValueError:
        return None
    scheme = parts.scheme.lower()
    if port is not None and ((scheme == "http" and port == 80) or (scheme == "https" and port == 443)):
        port = None
    netloc = (parts.hostname or "").lower() + (f":{port}" if port is not None else "")
    return urlunsplit((scheme, netloc, parts.path or "/", parts.query, ""))


def _extract_urls(text):
    # Pull candidate URLs out of free-text evidence, trimming trailing punctuation.
    return [m.rstrip(".,;:'\")]}") for m in _URL_RE.findall(text or "")]


async def _auto_bind_task_traffic(finding_id, task_id, created_at, asset_ids, evidence="", summary=""):
    """Attach the finding's own task traffic matching a URL it names. Best effort.

    Candidates come from the finding's linked asset URLs and from URLs parsed out
    of its evidence/summary. Matching is scoped to this finding's task_id, so a URL
    (even an attacker-reflected one in evidence) can only ever resolve to this
    task's own traffic, and the binding is role=supporting, never proof.
    """
    from deadfall.server.routes_traffic import _get_store
    from deadfall.evidence.collector import capture_traffic_snapshot, bind_traffic_to_finding

    candidates = set()
    if asset_ids:
        rows = await pool().fetch(
            "SELECT url FROM assets WHERE id = ANY($1::bigint[]) AND url IS NOT NULL",
            [int(a) for a in asset_ids],
        )
        candidates.update(_normalize_url(row["url"]) for row in rows)
    for raw in _extract_urls(evidence) + _extract_urls(summary):
        candidates.add(_normalize_url(raw))
    candidates.discard(None)
    if not candidates:
        return

    store = _get_store()
    lower = created_at.timestamp() - _AUTO_BIND_SKEW_SECONDS
    upper = time.time()
    bound = 0
    for exchange in await store.search(task_id=int(task_id), limit=200):
        if bound >= _AUTO_BIND_LIMIT:
            break
        captured = exchange.get("captured_at")
        if captured is None or not (lower <= captured <= upper):
            continue
        if _normalize_url(exchange["url"]) not in candidates:
            continue
        ident = exchange["id"]
        row = await store.get(ident)
        req = await store.body(ident, "req")
        resp = await store.body(ident, "resp")
        if row is None or req is None or resp is None:
            continue
        snapshot = await capture_traffic_snapshot(
            ident,
            row["url"],
            row["method"],
            row["status"],
            row["content_type"],
            row["req_head"],
            row["resp_head"],
            req,
            resp,
            int(row["captured_at"]),
        )
        await bind_traffic_to_finding(finding_id, snapshot, role="supporting")
        bound += 1


async def record_finding(
    task_id: int,
    vulnclass: str,
    name: str,
    evidence: str,
    *,
    severity: str = "info",
    asset_ids: list[int] | None = None,
    summary: str = "",
    counterevidence: str = "",
    confidence_rationale: str = "",
    node_id: int | None = None,
    intent_id: int | None = None,
    worker: str = "",
    traffic_refs: list[dict] | None = None,
    evidence_hint_id: int | None = None,
) -> int | None:
    """Commit the finding, graph node, anchors and delivery event together."""
    from deadfall.evidence.collector import EVIDENCE_LOCK_KEY, prepare_traffic_evidence, persist_prepared_evidence
    from deadfall.db.lifecycle import lock_task

    async with pool().acquire() as db, db.transaction():
        await db.execute("SELECT pg_advisory_xact_lock($1)", EVIDENCE_LOCK_KEY)
        task = await lock_task(db, task_id)
        from deadfall.db.intent_leases import assert_owner

        await assert_owner(db)
        refs = list(traffic_refs or [])
        if evidence_hint_id is not None and int(evidence_hint_id) != 0:
            if int(evidence_hint_id) < 0:
                raise ValueError("evidence_hint_id must be a valid hint node ID")
            hint = await db.fetchrow(
                "SELECT payload FROM exploration_nodes WHERE id=$1 AND exploration_id=$2 AND kind='hint' FOR SHARE",
                int(evidence_hint_id),
                task["exploration_id"],
            )
            if hint is None:
                # Degrade gracefully when a stale hint ID was passed alongside explicit traffic_refs.
                if not refs:
                    raise ValueError("evidence_hint_id must be a hint node of this task; inherited hints are read-only")
            else:
                payload = json.loads(hint["payload"]) if isinstance(hint["payload"], str) else hint["payload"]
                refs.extend(payload.get("traffic_refs") or [])
        prepared = await prepare_traffic_evidence(refs)
        canonical_severity = str(severity or "info").strip().lower() or "info"
        from deadfall.agent.finding_dedup import finding_fingerprint

        fingerprint = finding_fingerprint(vulnclass, name, evidence, summary, asset_ids)
        existing = await db.fetchval(
            "SELECT id FROM findings WHERE task_id=$1 AND ("
            "(vulnclass=$2 AND evidence=$3) OR ($4<>'' AND fingerprint=$4))",
            task_id,
            vulnclass,
            evidence,
            fingerprint,
        )
        if existing is not None:
            return None
        eid = task["exploration_id"]
        if intent_id is not None and not await db.fetchval(
            "SELECT id FROM exploration_nodes WHERE id=$1 AND exploration_id=$2 AND kind='intent'", intent_id, eid
        ):
            raise ValueError("intent_id must belong to this task")
        data = {
            "vulnclass": vulnclass,
            "name": name,
            "severity": canonical_severity,
            "summary": summary,
            "counterevidence": counterevidence,
            "confidence_rationale": confidence_rationale,
            "evidence": evidence,
            "asset_ids": asset_ids or [],
            "fingerprint": fingerprint,
        }
        if node_id is not None:
            node = await db.fetchrow(
                "SELECT id,kind FROM exploration_nodes WHERE id=$1 AND exploration_id=$2",
                node_id,
                eid,
            )
            if node is None or node["kind"] != "finding":
                raise ValueError("finding node does not belong to the task")
        else:
            node_id = await db.fetchval(
                "INSERT INTO exploration_nodes(exploration_id,kind,state,payload,owner,origin) "
                "VALUES($1,'finding','confirmed',$2::jsonb,$3,'worker') RETURNING id",
                eid,
                json.dumps(data),
                worker,
            )
        if intent_id:
            await db.execute(
                "INSERT INTO exploration_edges(exploration_id,src_id,dst_id,rel) VALUES($1,$2,$3,'yields') ON CONFLICT DO NOTHING",
                eid,
                intent_id,
                node_id,
            )
        for asset_id in dict.fromkeys(asset_ids or []):
            await db.execute(
                "INSERT INTO exploration_anchors(node_id,asset_id) VALUES($1,$2) ON CONFLICT DO NOTHING",
                node_id,
                asset_id,
            )
        finding = await db.fetchrow(
            "INSERT INTO findings(task_id,node_id,vulnclass,name,severity,summary,evidence,worker,asset_ids,counterevidence,confidence_rationale,fingerprint) "
            "VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9::jsonb,$10,$11,$12) RETURNING *",
            task_id,
            node_id,
            vulnclass,
            name,
            canonical_severity,
            summary,
            evidence,
            worker,
            json.dumps(asset_ids or []),
            counterevidence,
            confidence_rationale,
            fingerprint,
        )
        await persist_prepared_evidence(db, finding["id"], prepared)
        snapshot = {
            **dict(finding),
            "event": "finding_created",
            "task_name": task["name"],
            "task_description": task["description"],
        }
        await db.execute(
            "INSERT INTO notification_events(kind,finding_id,snapshot) VALUES('finding_created',$1,$2::jsonb)",
            finding["id"],
            json.dumps(snapshot, default=str),
        )
    log.info("recorded finding %d for task %d", finding["id"], task_id)
    if not refs:
        try:
            from deadfall.db.settings import get_setting, AGENT_TRAFFIC_BINDING_DEFAULT

            if await get_setting("agent_traffic_binding", AGENT_TRAFFIC_BINDING_DEFAULT):
                await _auto_bind_task_traffic(
                    finding["id"], task_id, task["created_at"], list(asset_ids or []), evidence, summary
                )
        except Exception:
            log.exception("auto-bind traffic failed for finding %d", finding["id"])
    return finding["id"]
