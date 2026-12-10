from __future__ import annotations

import json
import logging
from typing import Any

from deadfall.agent.planner import ExplorationGraph
from deadfall.db.connection import pool
from deadfall.agent.graph_nodes import hydrate, persisted_payload
from deadfall.db.exploration_sources import direct_sources

log = logging.getLogger("deadfall.agent.coldgraph")


async def load_graph(exploration_id: int) -> ExplorationGraph:
    p = pool()

    graph = ExplorationGraph(exploration_id=str(exploration_id))

    goals = await p.fetch(
        "SELECT * FROM exploration_nodes WHERE exploration_id = $1 AND kind = 'goal' ORDER BY id",
        exploration_id,
    )
    graph.goals = [hydrate(dict(r)) for r in goals]

    intents = await p.fetch(
        "SELECT * FROM exploration_nodes WHERE exploration_id = $1 AND kind = 'intent' ORDER BY priority DESC, id ASC",
        exploration_id,
    )
    graph.intents = [hydrate(dict(r)) for r in intents]

    facts = await p.fetch(
        "SELECT * FROM exploration_nodes WHERE exploration_id = $1 AND kind = 'fact' ORDER BY id DESC LIMIT 100",
        exploration_id,
    )
    graph.facts = [hydrate(dict(r)) for r in facts]

    assets = await p.fetch(
        "SELECT a.* FROM assets a JOIN exploration_anchors ea ON ea.asset_id = a.id "
        "JOIN exploration_nodes en ON en.id = ea.node_id "
        "WHERE en.exploration_id = $1 ORDER BY a.id",
        exploration_id,
    )
    graph.assets = [dict(r) for r in assets]
    graph.hints = [hydrate(dict(r)) for r in await p.fetch(
        "SELECT * FROM exploration_nodes WHERE exploration_id=$1 AND kind='hint' AND state='active' ORDER BY id", exploration_id)]
    graph.edges = [dict(r) for r in await p.fetch("SELECT * FROM exploration_edges WHERE exploration_id=$1 ORDER BY src_id,dst_id,rel", exploration_id)]
    graph.findings = [dict(r) for r in await p.fetch(
        "SELECT f.node_id AS id,f.id AS finding_id,f.node_id,f.node_id AS finding_node_id,f.task_id,f.name,f.vulnclass,f.severity,f.summary,f.verification_status,f.status,"
        "(SELECT count(*) FROM finding_traffic_bindings b WHERE b.finding_id=f.id) AS traffic_evidence_count FROM findings f "
        "JOIN tasks t ON t.id=f.task_id WHERE t.exploration_id=$1 ORDER BY f.created_at DESC,f.id DESC", exploration_id)]

    # Completed source history is read-only context. Inherited intents never
    # enter this task's frontier or get written back by save_graph().
    for source in await direct_sources(exploration_id):
        rows = await p.fetch(
            "SELECT n.*,f.id AS finding_id,f.node_id AS finding_node_id,"
            "(SELECT count(*) FROM finding_traffic_bindings b WHERE b.finding_id=f.id) AS traffic_count "
            "FROM exploration_nodes n LEFT JOIN findings f ON f.node_id=n.id WHERE n.exploration_id=$1 "
            "AND n.kind IN ('fact','intent','goal','hint','finding','digest') "
            "AND (n.kind<>'intent' OR n.state IN ('done','blocked','exhausted','stopped')) ORDER BY n.id",
            source["exploration_id"],
        )
        source_nodes = []
        for row in rows:
            node = hydrate(dict(row))
            node.update(inherited=True, source_task_id=source["task_id"])
            source_nodes.append(node)
            if row["kind"] == "fact":
                graph.facts.append(node)
            elif row["kind"] == "intent":
                graph.intents.append(node)
        visible = {node["id"] for node in source_nodes}
        source_edges = [
            {**dict(r), "inherited": True, "source_task_id": source["task_id"]}
            for r in await p.fetch("SELECT * FROM exploration_edges WHERE exploration_id=$1 ORDER BY src_id,dst_id,rel", source["exploration_id"])
            if r["src_id"] in visible and r["dst_id"] in visible
        ]
        graph.edges.extend(source_edges)
        graph.source_context.append({"task_id": source["task_id"], "nodes": source_nodes, "edges": source_edges})
        source_assets = await p.fetch(
            "SELECT DISTINCT a.* FROM assets a JOIN exploration_anchors ea ON ea.asset_id=a.id "
            "JOIN exploration_nodes n ON n.id=ea.node_id WHERE n.exploration_id=$1 ORDER BY a.id",
            source["exploration_id"],
        )
        known = {asset["id"] for asset in graph.assets}
        graph.assets.extend(
            {**dict(asset), "inherited": True, "source_task_id": source["task_id"]}
            for asset in source_assets if asset["id"] not in known
        )

    return graph


async def claim_intent(exploration_id: int, intent_id: int) -> dict | None:
    """Claim open work and return its current selection in the same SQL operation.

    Skill edits lock this row and reject running work: edits committed first are
    included here, and edits arriving after the claim cannot change this session.
    """
    from deadfall.db.intent_leases import claim

    row = await claim(exploration_id, intent_id)
    return hydrate(dict(row)) if row else None


async def save_graph(graph: ExplorationGraph) -> None:
    p = pool()
    eid = int(graph.exploration_id)
    updates = []
    async with p.acquire() as conn, conn.transaction():
        from deadfall.db.lifecycle import lock_task
        from deadfall.db.intent_leases import assert_owner

        tid = await conn.fetchval("SELECT id FROM tasks WHERE exploration_id=$1", eid)
        if tid:
            await lock_task(conn, tid, shared=True)
        await assert_owner(conn)
        root = await conn.fetchval(
            "SELECT id FROM exploration_nodes WHERE exploration_id=$1 AND kind='fact' "
            "AND state='origin' ORDER BY id LIMIT 1",
            eid,
        )
        for kind, nodes in (("intent", graph.intents), ("fact", graph.facts)):
            for node in nodes:
                if node.get("inherited"):
                    continue
                node_id = node.get("id")
                existing = isinstance(node_id, int) or (isinstance(node_id, str) and node_id.isdigit())
                if kind == "fact" and existing and not node.get("_new"):
                    continue
                state = node.get("state") or ("open" if kind == "intent" else "confirmed")
                if kind == "intent" and state == "pending":
                    state = "open"
                data = persisted_payload(node)
                if kind == "fact":
                    from deadfall.agent.fact_provenance import normalize_source

                    data["source"] = normalize_source(data.get("source", ""))
                if kind == "intent":
                    from deadfall.agent.skill_policy import selection

                    data = {**selection(data), **data}
                data = json.dumps(data)
                saved_id = None
                if existing:
                    saved_id = await conn.fetchval(
                        "UPDATE exploration_nodes SET state=CASE WHEN state IN ('paused','deleted','stopped') "
                        "OR (state='running' AND $1='open') "
                        "OR coalesce((payload->>'skill_revision')::bigint,0)<>$7 THEN state ELSE $1 END, "
                        "lease_token=CASE WHEN $1<>'running' AND NOT (state IN ('paused','deleted','stopped') "
                        "OR (state='running' AND $1='open') "
                        "OR coalesce((payload->>'skill_revision')::bigint,0)<>$7) THEN '' ELSE lease_token END, "
                        "lease_expires_at=CASE WHEN $1<>'running' AND NOT (state IN ('paused','deleted','stopped') "
                        "OR (state='running' AND $1='open') "
                        "OR coalesce((payload->>'skill_revision')::bigint,0)<>$7) THEN NULL ELSE lease_expires_at END, "
                        "payload=$2::jsonb || (payload - ARRAY(SELECT jsonb_object_keys(payload) "
                        "EXCEPT SELECT unnest(ARRAY['messages','required_skills','skill_rationale',"
                        "'no_skill_reason','skill_revision']::text[]))), "
                        "blocked_reason=CASE WHEN coalesce((payload->>'skill_revision')::bigint,0)<>$7 "
                        "THEN blocked_reason ELSE $3 END, updated_at=now() "
                        "WHERE id=$4 AND exploration_id=$5 AND kind=$6 "
                        "AND (lease_token='' OR lease_token=$8) RETURNING id",
                        state,
                        data,
                        node.get("blocked_reason"),
                        int(node_id),
                        eid,
                        kind,
                        int(node.get("skill_revision", 0)),
                        node.get("lease_token", ""),
                    )
                    if saved_id is None:
                        still_exists = await conn.fetchval(
                            "SELECT EXISTS(SELECT 1 FROM exploration_nodes WHERE id=$1 AND exploration_id=$2 AND kind=$3)",
                            int(node_id),
                            eid,
                            kind,
                        )
                        if not still_exists:
                            # A concurrent hard deletion is authoritative.
                            updates.append((node, node_id, "deleted"))
                        continue
                if saved_id is None:
                    saved_id = await conn.fetchval(
                        "INSERT INTO exploration_nodes (exploration_id,kind,state,payload,priority,origin) "
                        "VALUES ($1,$2,$3,$4::jsonb,$5,$6) RETURNING id",
                        eid,
                        kind,
                        state,
                        data,
                        node.get("priority", 0),
                        "planner",
                    )
                    if root and kind == "intent":
                        await conn.execute(
                            "INSERT INTO exploration_edges(exploration_id,src_id,dst_id,rel) "
                            "VALUES($1,$2,$3,'spawns') ON CONFLICT DO NOTHING",
                            eid,
                            root,
                            saved_id,
                        )
                    from deadfall.notify.events import emit_exploration_broadcast

                    await emit_exploration_broadcast(
                        conn,
                        exploration_id=eid,
                        node_id=saved_id,
                        node_kind=kind,
                        state=state,
                        payload=data,
                        origin="planner",
                    )
                updates.append((node, saved_id, state))
    # Only publish assigned IDs after the transaction commits.
    for node, node_id, state in updates:
        node.update(id=node_id, state=state)
        node.pop("_new", None)


async def snapshot_graph(exploration_id: int) -> dict[str, Any]:
    graph = await load_graph(exploration_id)
    return {
        "exploration_id": graph.exploration_id,
        "goals": graph.goals,
        "intents": graph.intents,
        "facts": graph.facts,
        "assets": graph.assets,
        "hints": graph.hints,
        "findings": graph.findings,
        "edges": graph.edges,
        "source_context": graph.source_context,
        "summary": graph.summary(),
    }
