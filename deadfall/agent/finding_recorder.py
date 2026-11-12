from __future__ import annotations

import json
import logging

from deadfall.db.connection import pool

log = logging.getLogger("deadfall.agent.finding_recorder")


async def record_finding(
    task_id: int,
    vulnclass: str,
    name: str,
    evidence: str,
    *,
    severity: str = "info",
    asset_ids: list[int] | None = None,
    summary: str = "",
    node_id: int | None = None,
    intent_id: int | None = None,
    worker: str = "",
    traffic_refs: list[dict] | None = None,
    evidence_hint_id: int | None = None,
) -> int | None:
    """Commit the finding, graph node, anchors and delivery event together."""
    from deadfall.evidence.collector import EVIDENCE_LOCK_KEY, prepare_traffic_evidence, persist_prepared_evidence

    async with pool().acquire() as db, db.transaction():
        await db.execute("SELECT pg_advisory_xact_lock($1)", EVIDENCE_LOCK_KEY)
        task = await db.fetchrow("SELECT * FROM tasks WHERE id=$1 FOR UPDATE", task_id)
        if task is None or task["deleted_at"]:
            raise ValueError(f"task {task_id} not found")
        refs = list(traffic_refs or [])
        if evidence_hint_id is not None:
            if int(evidence_hint_id) <= 0:
                raise ValueError("evidence_hint_id must be a valid hint node ID")
            hint = await db.fetchrow(
                "SELECT payload FROM exploration_nodes WHERE id=$1 AND exploration_id=$2 AND kind='hint' FOR SHARE",
                int(evidence_hint_id),
                task["exploration_id"],
            )
            if hint is None:
                raise ValueError("evidence_hint_id must be a hint node of this task; inherited hints are read-only")
            payload = json.loads(hint["payload"]) if isinstance(hint["payload"], str) else hint["payload"]
            refs.extend(payload.get("traffic_refs") or [])
        prepared = await prepare_traffic_evidence(refs)
        existing = await db.fetchval(
            "SELECT id FROM findings WHERE task_id=$1 AND vulnclass=$2 AND evidence=$3",
            task_id,
            vulnclass,
            evidence,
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
            "severity": severity,
            "summary": summary,
            "evidence": evidence,
            "asset_ids": asset_ids or [],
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
            "INSERT INTO findings(task_id,node_id,vulnclass,name,severity,summary,evidence,worker,asset_ids) "
            "VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9::jsonb) RETURNING *",
            task_id,
            node_id,
            vulnclass,
            name,
            severity,
            summary,
            evidence,
            worker,
            json.dumps(asset_ids or []),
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
    return finding["id"]
