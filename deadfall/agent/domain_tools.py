"""DEADFALL domain tools backed by the same durable task graph as the API."""

from __future__ import annotations

import json
from deadfall.agent.graph_nodes import hydrate
from deadfall.agent.fact_provenance import SOURCES, normalize_source, validate_proof
from deadfall.agent.run_context import current
from deadfall.agent.tools import Tool, ToolRegistry
from deadfall.db.connection import pool
from deadfall.db.records import decoded

_READ = {
    "graph_overview",
    "list_findings",
    "list_facts",
    "node_detail",
    "expand_digest",
    "get_worker_output",
    "get_worker_trace",
    "search_all_worker_traces",
}
_BY_AGENT = {
    "worker": {
        "list_findings",
        "report_finding",
        "record_fact",
        "record_hypothesis",
        "list_hypotheses",
        "record_capability",
        "list_capabilities",
        "knowledge_lookup",
        "ingest_bbot",
        "ingest_scan_output",
        "record_coverage",
        "insert_assets",
        "list_assets",
        "save_task_credential",
        "list_task_credentials",
        "search_all_worker_traces",
        "get_worker_trace",
        "node_detail",
    },
    "planner": _READ
    | {
        "list_goals",
        "add_intent",
        "set_intent_skills",
        "prove_goal",
        "kill_work",
        "steer_work",
        "report_finding",
        "record_hypothesis",
        "list_hypotheses",
        "record_capability",
        "list_capabilities",
        "knowledge_lookup",
        "list_companies",
        "list_assets",
        "add_company_scope",
        "add_task_scope",
        "list_untested_assets",
    },
    "mainagent": _READ
    | {
        "add_hint",
        "add_intent",
        "set_intent_skills",
        "steer_work",
        "set_goals",
        "set_constraints",
        "insert_assets",
        "add_company_scope",
        "list_assets",
        "report_finding",
        "record_fact",
        "record_hypothesis",
        "list_hypotheses",
        "record_capability",
        "list_capabilities",
        "knowledge_lookup",
        "add_task_scope",
        "list_untested_assets",
    },
    "goals": {"set_goals", "set_constraints", "add_task_scope"},
    "auto": {"report_finding", "insert_assets", "add_company_scope", "list_assets", "list_companies", "knowledge_lookup"},
    "pentest": {
        "list_assets",
        "insert_assets",
        "report_finding",
        "list_findings",
        "list_companies",
        "save_task_credential",
        "list_task_credentials",
        "knowledge_lookup",
    },
}
_BY_AGENT["main"] = _BY_AGENT["mainagent"]
DEFAULT_BINDINGS = {
    key: [agent for agent, names in _BY_AGENT.items() if key in names]
    for key in set.union(*_BY_AGENT.values()) | {"goal_met", "list_worker_traces"}
}


def schema(properties: dict | None = None, required: tuple = ()) -> dict:
    return {"type": "object", "properties": properties or {}, "required": list(required)}


STR = {"type": "string"}
ID = {"type": "integer"}
IDS = {"type": "array", "items": ID}
ITEMS = {"type": "array", "items": {"type": "object"}}
TRAFFIC_REFS = {
    "type": "array",
    "items": {
        "type": "object",
        "properties": {
            "traffic_id": STR,
            "role": {"type": "string", "enum": ["baseline", "proof", "verification", "supporting"]},
            "note": STR,
        },
        "required": ["traffic_id"],
    },
}


def register(reg: ToolRegistry, exploration_id: int, task_id: int, company_id: int | None) -> None:
    def add(name, description, properties, handler, required=()):
        async def invoke(params):
            value = await handler(params)
            return value if isinstance(value, str) else json.dumps(value, default=str)

        reg.register(Tool(name, description, schema(properties, required), invoke))

    async def context():
        ctx = current.get()
        tid = task_id or (ctx.task_id if ctx else 0)
        eid = exploration_id or (ctx.exploration_id if ctx else 0)
        if not eid and tid:
            eid = await pool().fetchval("SELECT exploration_id FROM tasks WHERE id=$1", tid)
        if not eid:
            raise ValueError("this tool requires a task exploration")
        return tid, eid

    async def node(node_id, kinds=(), inherited=False, conn=None):
        _, eid = await context()
        db = conn or pool()
        allowed = [eid]
        if inherited:
            rows = await db.fetch(
                "SELECT s.exploration_id FROM tasks t JOIN task_relations r ON r.task_id=t.id JOIN tasks s ON s.id=r.source_task_id "
                "WHERE t.exploration_id=$1 AND s.deleted_at IS NULL",
                eid,
            )
            allowed += [r["exploration_id"] for r in rows]
        row = await db.fetchrow(
            "SELECT * FROM exploration_nodes WHERE id=$1 AND exploration_id=ANY($2::bigint[])", int(node_id), allowed
        )
        if not row or (kinds and row["kind"] not in kinds):
            raise ValueError("node must belong to this task" + (" or a direct source task" if inherited else ""))
        result = hydrate(dict(row))
        if row["exploration_id"] != eid:
            result.update(
                inherited=True,
                source_task_id=await db.fetchval(
                    "SELECT id FROM tasks WHERE exploration_id=$1 AND deleted_at IS NULL ORDER BY id LIMIT 1",
                    row["exploration_id"],
                ),
            )
        return result

    async def create(kind, item, default=None, *, deduplicate=False):
        tid, eid = await context()
        ctx = current.get()
        summary = str(item.get("summary") or item.get("text") or item.get("description") or "").strip()
        if not summary:
            raise ValueError("summary/text must not be empty")
        state = {"fact": "confirmed", "intent": "open", "goal": "open", "hint": "active"}[kind]
        payload = {k: v for k, v in item.items() if k not in ("asset_ids", "parent_ids", "intent_id", "priority")}
        payload["text" if kind in ("goal", "hint") else "summary"] = summary
        # Writer identity is assigned by the server, never accepted from tool data.
        payload.pop("origin", None)
        if kind == "fact":
            if item.get("assets") is not None:
                raise ValueError("record_fact records facts only; use insert_assets for discovered assets")
            payload["source"] = normalize_source(item.get("source", ""))
        if kind == "intent":
            from deadfall.agent.skill_policy import mode_for_task, selection, validate_selection

            payload.update(selection(item))
            if await mode_for_task(tid) == "enforce":
                validate_selection(payload)
        anchors = [int(a) for a in item.get("asset_ids", [])]
        if kind == "intent" and anchors:
            from deadfall.db.asset_intercept_match import gate_inputs

            reason = await gate_inputs({"asset_ids": anchors}, tid)
            if reason:
                raise ValueError(reason)
        if kind == "hint" and item.get("traffic_refs"):
            from deadfall.db.settings import get_setting, AGENT_TRAFFIC_BINDING_DEFAULT
            from deadfall.server.routes_traffic import _get_store

            if not await get_setting("agent_traffic_binding", AGENT_TRAFFIC_BINDING_DEFAULT):
                raise ValueError("automatic agent traffic binding is off; hand over text only")
            for ref in item["traffic_refs"]:
                if not ref.get("traffic_id") or not await _get_store().get(str(ref["traffic_id"])):
                    raise ValueError("hint traffic reference does not exist")
                if ref.get("role", "supporting") not in ("baseline", "proof", "verification", "supporting"):
                    raise ValueError("invalid traffic role")
        parents = [int(p) for p in item.get("parent_ids", [])] if kind == "intent" else []
        owner = int(item.get("intent_id") or default or (ctx.intent_id if ctx and kind == "fact" else 0) or 0)
        async with pool().acquire() as conn, conn.transaction():
            from deadfall.db.lifecycle import lock_task
            from deadfall.db.intent_leases import assert_owner

            if tid:
                await lock_task(conn, tid, shared=True)
            await assert_owner(conn)
            if kind == "fact":
                from deadfall.agent.fact_provenance import verify_fact_evidence

                prov = await verify_fact_evidence(
                    conn,
                    exploration_id=eid,
                    task_id=tid,
                    source=payload["source"],
                    confidence=payload.get("confidence", ""),
                    evidence=str(payload.get("evidence", "")),
                    summary=summary,
                    intent_id=owner or None,
                    traffic_refs=item.get("traffic_refs"),
                    activity_ids=item.get("activity_ids"),
                )
                payload["confidence"] = prov["confidence"]
                payload["provenance_tier"] = prov["provenance_tier"]
                if prov["evidence_verified"] is not None:
                    payload["evidence_verified"] = prov["evidence_verified"]
                if prov["verified_activity_ids"]:
                    payload["verified_activity_ids"] = prov["verified_activity_ids"]
                if prov["verified_traffic_ids"]:
                    payload["verified_traffic_ids"] = prov["verified_traffic_ids"]
            if kind == "fact" and deduplicate:
                await conn.execute("SELECT pg_advisory_xact_lock(hashtextextended($1,0))", f"scan-facts:{eid}")
                existing = await conn.fetchval(
                    "SELECT id FROM exploration_nodes WHERE exploration_id=$1 AND kind='fact' "
                    "AND payload->>'source'=$2 AND payload->>'summary'=$3 AND coalesce(payload->>'detail','')=$4 LIMIT 1",
                    eid, payload["source"], summary, payload.get("detail", ""),
                )
                if existing:
                    return existing, True
            if owner:
                await node(owner, ("intent",), conn=conn)
            for parent in parents:
                await node(parent, ("fact", "finding"), inherited=True, conn=conn)
            if anchors:
                found = await conn.fetchval("SELECT count(*) FROM assets WHERE id=ANY($1::bigint[])", anchors)
                if found != len(set(anchors)):
                    raise ValueError("unknown asset id")
            if kind == "intent":
                from deadfall.db.intent_admission import admit_intent

                admitted, reason = await admit_intent(eid, "intent", payload)
                if not admitted:
                    raise ValueError(reason)
            ident = await conn.fetchval(
                "INSERT INTO exploration_nodes(exploration_id,kind,payload,priority,state,origin) "
                "VALUES($1,$2,$3,$4,$5,$6) RETURNING id",
                eid,
                kind,
                json.dumps(payload),
                int(item.get("priority") or 5),
                state,
                ctx.agent_key if ctx else "agent",
            )
            for asset in set(anchors):
                await conn.execute("INSERT INTO exploration_anchors(node_id,asset_id) VALUES($1,$2)", ident, asset)
            if kind == "fact" and owner:
                parents, rel = [owner], "yields"
            elif kind in ("intent", "goal"):
                rel = "derived_from" if kind == "intent" else "spawns"
                if not parents:
                    origin = await conn.fetchval(
                        "SELECT id FROM exploration_nodes WHERE exploration_id=$1 AND kind='fact' AND state='origin' ORDER BY id LIMIT 1",
                        eid,
                    )
                    if origin:
                        parents = [origin]
            else:
                rel = "spawns"
            for parent in parents:
                await conn.execute(
                    "INSERT INTO exploration_edges(exploration_id,src_id,dst_id,rel) VALUES($1,$2,$3,$4) ON CONFLICT DO NOTHING",
                    eid,
                    parent,
                    ident,
                    rel,
                )
            from deadfall.notify.events import emit_exploration_broadcast

            await emit_exploration_broadcast(
                conn,
                exploration_id=eid,
                node_id=ident,
                node_kind=kind,
                state=state,
                payload=payload,
                origin=ctx.agent_key if ctx else "agent",
                task_id=tid,
                asset_ids=list(set(anchors)),
            )
        return (ident, False) if deduplicate else ident

    async def batch(params, collection, create_one):
        items = params.get(collection)
        if not items:
            return {"id": await create_one(params)}
        ids, errors = [], {}
        for i, item in enumerate(items):
            try:
                ids.append(await create_one(item))
            except (ValueError, TypeError) as exc:
                ids.append(0)
                errors[str(i)] = str(exc)
        return {"ids": ids, **({"errors": errors} if errors else {})}

    async def write_nodes(params, kind, collection):
        result = await batch(params, collection, lambda item: create(kind, item, params.get("intent_id")))
        ctx = current.get()
        ids = result.get("ids") or [result.get("id")]
        accepted = [ident for ident in ids if ident]
        if accepted and kind in ("intent", "goal", "hint"):
            tid, _ = await context()
            if kind == "hint":
                from deadfall.db.agent_events import emit

                await emit("hint", tid, {"ids": accepted, "origin": ctx.agent_key if ctx else "agent"})
            from deadfall.server.engine import get_engine

            try:
                get_engine().wake(tid)
            except RuntimeError:
                pass
        if accepted and kind in ("intent", "goal", "hint") and ctx and ctx.agent_key in ("main", "mainagent", "auto"):
            from deadfall.server.routes_task_workflows import revive

            tid, _ = await context()
            await revive(tid)
        return result

    async def facts(p):
        return await write_nodes(p, "fact", "facts")

    async def intents(p):
        return await write_nodes(p, "intent", "intents")

    async def goals(p):
        items = p.get("goals")
        if items is not None:
            if not isinstance(items, list) or not items:
                raise ValueError("set_goals requires a non-empty structured goals array")
            for idx, item in enumerate(items):
                if not isinstance(item, dict) or len(str(item.get("text") or item.get("summary") or "").strip()) < 10:
                    raise ValueError(f"goal[{idx}] must be a structured object with concrete text (min 10 chars)")
        elif len(str(p.get("text") or p.get("summary") or "").strip()) < 10:
            raise ValueError("set_goals requires concrete goal text (min 10 chars)")
        return await write_nodes(p, "goal", "goals")

    async def hints(p):
        return await write_nodes(p, "hint", "hints")

    async def constraints(p):
        async def one(item):
            tid, eid = await context()
            kind = str(item.get("type") or "deny").lower()
            text = str(item.get("text") or "").strip()
            if kind not in ("allow", "deny") or not text:
                raise ValueError("constraint requires text and type allow/deny")
            ctx = current.get()
            async with pool().acquire() as conn, conn.transaction():
                from deadfall.db.lifecycle import lock_task
                from deadfall.db.intent_leases import assert_owner
                await lock_task(conn, tid, shared=True)
                await assert_owner(conn)
                return await conn.fetchval(
                    "INSERT INTO task_constraints(exploration_id,kind,text,origin) VALUES($1,$2,$3,$4) RETURNING id",
                    eid, kind, text, ctx.agent_key if ctx else "agent")

        return await batch(p, "constraints", one)

    async def listing(kind, p):
        _, eid = await context()
        if kind == "fact":
            requested = int(p.get("limit", 20))
            maximum = min(100, requested if requested > 0 else 20)
            before = max(0, int(p.get("before") or 0))
            query = str(p.get("q") or "").strip()
            where = (
                "kind='fact' AND (exploration_id=$1 OR exploration_id IN (SELECT s.exploration_id FROM tasks t "
                "JOIN task_relations r ON r.task_id=t.id JOIN tasks s ON s.id=r.source_task_id "
                "WHERE t.exploration_id=$1 AND s.deleted_at IS NULL)) "
                "AND ($2='' OR strpos(lower(coalesce(n.payload->>'summary',n.payload->>'text','')),lower($2))>0)")
            total = await pool().fetchval("SELECT count(*) FROM exploration_nodes n WHERE " + where, eid, query)
            rows = await pool().fetch(
                "SELECT n.*,(n.exploration_id<>$1) AS inherited,"
                "(SELECT id FROM tasks WHERE exploration_id=n.exploration_id LIMIT 1) AS source_task_id "
                "FROM exploration_nodes n WHERE " + where + " AND ($3::bigint=0 OR n.id<$3) ORDER BY n.id DESC LIMIT $4",
                eid, query, before, maximum + 1)
            from deadfall.agent.planner_context import node_summary

            items = [node_summary(hydrate(dict(r))) for r in rows[:maximum]]
            return {"items": items, "facts": items, "total": total,
                    "has_more": len(rows) > maximum, "next_before": items[-1]["id"] if len(rows) > maximum else 0}
        if kind == "goal":
            rows = await pool().fetch(
                "SELECT * FROM exploration_nodes WHERE exploration_id=$1 AND kind=$2 ORDER BY id LIMIT $3",
                eid,
                kind,
                min(int(p.get("limit", 100)), 1000),
            )
        elif kind == "finding":
            rows = await pool().fetch(
                "SELECT f.*,f.id AS finding_id,n.id AS id,n.id AS node_id,n.id AS finding_node_id,n.state,n.kind,n.origin,"
                "(t.exploration_id<>$1) AS inherited,t.id AS source_task_id,"
                "(SELECT count(*) FROM finding_traffic_bindings b WHERE b.finding_id=f.id) AS traffic_evidence_count "
                "FROM findings f JOIN tasks t ON t.id=f.task_id LEFT JOIN exploration_nodes n ON n.id=f.node_id "
                "WHERE t.deleted_at IS NULL AND (t.exploration_id=$1 OR t.id IN "
                "(SELECT r.source_task_id FROM task_relations r JOIN tasks current ON current.id=r.task_id WHERE current.exploration_id=$1)) "
                "ORDER BY f.created_at DESC,f.id DESC LIMIT $2", eid,
                min(int(p.get("limit", 100)), 1000),
            )
            from deadfall.agent.planner_context import node_summary
            return [node_summary({**dict(r), "traffic_count": r["traffic_evidence_count"]}) for r in rows]
        return [hydrate(dict(r)) for r in rows]

    async def prove(p):
        _, eid = await context()
        async with pool().acquire() as conn, conn.transaction():
            goal = await node(p["goal_id"], ("goal",), conn=conn)
            ev = await node(p["evidence_id"], ("fact", "finding"), inherited=True, conn=conn)
            if ev.get("kind") == "finding":
                finding_status = await conn.fetchval("SELECT status FROM findings WHERE node_id=$1", ev["id"])
                if finding_status is not None:
                    ev = {**ev, "status": finding_status}
            validate_proof(ev)
            await conn.execute(
                "INSERT INTO exploration_edges(exploration_id,src_id,dst_id,rel) VALUES($1,$2,$3,'proves') ON CONFLICT DO NOTHING",
                eid,
                ev["id"],
                goal["id"],
            )
            await conn.execute("UPDATE exploration_nodes SET state='met',updated_at=now() WHERE id=$1", goal["id"])
        return {"goal_id": goal["id"], "state": "met", "reason": p.get("reason", "")}

    async def complete(p):
        _, eid = await context()
        if not str(p.get("reason", "")).strip():
            raise ValueError("completion requires evidence/reason")
        if await pool().fetchval(
            "SELECT count(*) FROM exploration_nodes WHERE exploration_id=$1 AND kind='goal' AND state<>'met'", eid
        ):
            raise ValueError("Goals remain open; use prove_goal with observed evidence for each goal")
        return {"complete": True, "reason": p["reason"]}

    async def overview(p):
        from deadfall.agent.coldgraph import load_graph

        _, eid = await context()
        graph = await load_graph(eid)
        from deadfall.agent.graph_compactor import planning_view

        return await planning_view(graph)

    async def detail(p):
        row = await node(p.get("node_id") or p.get("id"), inherited=True)
        return row

    async def control(p, action):
        from deadfall.agent.worker_control import send, interrupt

        ident = p.get("intent_id") or p.get("node_id")
        await node(ident, ("intent",))
        if action == "steer":
            message = str(p.get("message") or p.get("instruction") or "").strip()
            if not message:
                raise ValueError("message is required")
            live = send(ident, message)
            _, eid = await context()
            await pool().execute(
                "INSERT INTO activity(exploration_id,node_id,worker,kind,detail) VALUES($1,$2,'mainagent','worker_message',$3)",
                eid,
                int(ident),
                message,
            )
            return {"delivered": live, "intent_id": int(ident)}
        await pool().execute(
            "UPDATE exploration_nodes SET state='stopped',blocked_reason=$2,updated_at=now() WHERE id=$1",
            int(ident),
            str(p.get("reason") or "stopped by planner"),
        )
        interrupt(ident)
        return {"intent_id": int(ident), "state": "stopped"}

    async def trace(p, search_all=False):
        _, eid = await context()
        ident = int(p.get("intent_id") or 0)
        if not ident and not search_all:
            raise ValueError("intent_id is required")
        intent = await node(ident, ("intent",), inherited=True) if ident else None
        provenance = {key: intent[key] for key in ("inherited", "source_task_id") if intent and key in intent}
        query = str(p.get("q") or p.get("query") or p.get("keyword") or "").strip()
        if search_all and not query:
            raise ValueError("q is required")
        if p.get("step_ids"):
            requested = []
            for value in p["step_ids"]:
                try:
                    value = int(value)
                except (ValueError, TypeError):
                    continue
                if value > 0 and value not in requested:
                    requested.append(value)
            ids = requested[:5]
            rows = await pool().fetch(
                "SELECT * FROM activity WHERE exploration_id=$1 AND ($2::bigint=0 OR node_id=$2) AND id=ANY($3::bigint[]) AND kind<>'thinking' ORDER BY id",
                intent["exploration_id"] if intent else eid,
                ident,
                ids,
            )
            result = {
                "intent_id": ident,
                "steps": [
                    {
                        "step_id": r["id"],
                        "kind": r["kind"],
                        "tool": r["tool"],
                        "is_error": r["is_error"],
                        "detail": r["detail"],
                        **provenance,
                    }
                    for r in rows
                ],
                "returned_step_ids": ids,
                **provenance,
            }
            if requested[5:]:
                result.update(
                    omitted_step_ids=requested[5:],
                    notice="At most 5 steps' full content per call; fetch the omitted step IDs separately if needed.",
                )
            return result
        source_rows = await pool().fetch(
            "SELECT s.exploration_id,s.id FROM tasks t JOIN task_relations r ON r.task_id=t.id "
            "JOIN tasks s ON s.id=r.source_task_id WHERE t.exploration_id=$1 AND s.deleted_at IS NULL",
            eid,
        )
        source_ids = {r["exploration_id"]: r["id"] for r in source_rows}
        allowed = [intent["exploration_id"]] if intent else [eid, *source_ids]
        ctx = current.get()
        exclude = ctx.intent_id if ctx and search_all else 0
        rows = await pool().fetch(
            "SELECT * FROM activity WHERE exploration_id=ANY($1::bigint[]) "
            "AND ($2::bigint=0 OR node_id=$2) AND kind<>'thinking' AND ($3::text='' OR detail ILIKE '%'||$3||'%' OR summary ILIKE '%'||$3||'%') "
            "AND ($6::bigint=0 OR node_id IS DISTINCT FROM $6) "
            "AND node_id IN (SELECT id FROM exploration_nodes WHERE kind='intent') ORDER BY id DESC LIMIT $4 OFFSET $5",
            allowed,
            ident,
            query,
            min(max(int(p.get("limit") or 100), 1), 500),
            max(int(p.get("offset", 0)), 0),
            exclude or 0,
        )
        steps = []
        for row in reversed(rows):
            step = {
                "step_id": row["id"],
                "kind": row["kind"],
                "tool": row["tool"],
                "is_error": row["is_error"],
                "summary": (row["summary"] or "").split("\n")[0][:100],
            }
            if search_all:
                step.update(intent_id=row["node_id"], worker=row["worker"])
            if row["exploration_id"] in source_ids:
                step.update(inherited=True, source_task_id=source_ids[row["exploration_id"]])
            steps.append(step)
        return {"query": query, "hits": steps} if search_all else {"intent_id": ident, "steps": steps, **provenance}

    async def search_traces(p):
        return await trace(p, search_all=True)

    async def output(p):
        intent = await node(p["intent_id"], ("intent",), inherited=True)
        row = await pool().fetchrow(
            "SELECT * FROM activity WHERE node_id=$1 AND kind IN ('result','text') AND (COALESCE(detail,'')<>'' OR COALESCE(summary,'')<>'') "
            "ORDER BY (kind='result') DESC,id DESC LIMIT 1",
            intent["id"],
        )
        return {
            "intent_id": intent["id"],
            "final_text": (row["detail"] or row["summary"]) if row else "(this work has no output yet)",
            "summary": row["summary"] if row else "",
            "is_error": row["is_error"] if row else False,
            **{key: intent[key] for key in ("inherited", "source_task_id") if key in intent},
        }

    async def trace_index(p):
        from deadfall.agent.coldgraph import load_graph
        from deadfall.agent.graph_nodes import text

        _, eid = await context()
        graph = await load_graph(eid)
        query = str(p.get("q") or "").strip().lower()
        works = [
            {
                "intent_id": n["id"],
                "summary": text(n),
                "state": n["state"],
                **{key: n[key] for key in ("inherited", "source_task_id") if key in n},
            }
            for n in graph.intents
            if n["state"] in ("running", "done", "exhausted", "blocked", "stopped")
            and not (n.get("inherited") and n["state"] == "running")
            and (not query or query in text(n).lower())
        ]
        return {"works": works[: min(max(int(p.get("limit") or 50), 1), 500)]}

    async def assets(p):
        from deadfall.db.asset_query import compile_dsl
        from deadfall.db.task_views import COVERAGE

        ctx = current.get()
        tid = task_id or (ctx.task_id if ctx else 0)
        args = [tid] if tid else []
        ids = [int(p["id"])] if p.get("id") else [int(value) for value in p.get("ids", [])]
        if ids:
            args.append(ids)
            where = f"id=ANY(${len(args)}::bigint[])"
        else:
            dsl = p.get("dsl") or p.get("query") or p.get("q") or ""
            if not dsl.strip():
                raise ValueError("dsl must not be empty when id/ids are not passed")
            where, dsl_args = compile_dsl(dsl, base=len(args))
            args += dsl_args
            if p.get("type"):
                args.append(p["type"])
                where += f" AND type=${len(args)}"
            if p.get("company_id"):
                args.append(int(p["company_id"]))
                where += f" AND company_id=${len(args)}"
        prefix = f"WITH {COVERAGE} " if tid else ""
        if tid:
            where = f"({where}) AND id IN (SELECT id FROM target)"
        args += [min(max(int(p.get("limit") or 10), 1), 500), max(int(p.get("offset", 0)), 0)]
        rows = await pool().fetch(
            prefix
            + f"SELECT * FROM assets WHERE {where} ORDER BY last_seen DESC,id DESC LIMIT ${len(args) - 1} OFFSET ${len(args)}",
            *args,
        )
        return {"count": len(rows), "assets": [decoded(r) for r in rows]}

    async def untested(p):
        from deadfall.db.task_views import coverage_assets

        tid, _ = await context()
        rows = await coverage_assets(tid)
        selected = [r for r in rows if not r["tested"] and (not p.get("type") or r["type"] == p["type"])]
        page = max(int(p.get("page", 1)), 1)
        limit = max(1, min(int(p.get("page_size") or p.get("limit") or 10), 500))
        offset = max(int(p.get("offset", (page - 1) * limit)), 0)
        items = [
            {
                "id": r["id"],
                "type": r["type"],
                "label": r.get("url") or r.get("domain") or r.get("ip") or r.get("app_name") or str(r["id"]),
            }
            for r in selected[offset : offset + limit]
        ]
        return {"total": len(selected), "assets": items, "page": page, "page_size": limit}

    async def companies(p):
        rows = await pool().fetch(
            "SELECT c.id,c.name,(SELECT count(*) FROM assets a WHERE a.company_id=c.id) AS asset_count,"
            "ARRAY(SELECT raw FROM company_scope s WHERE s.company_id=c.id ORDER BY s.id) AS scope "
            "FROM companies c WHERE ($1::text='' OR c.name ILIKE '%'||$1||'%') ORDER BY c.id",
            str(p.get("search") or "").strip(),
        )
        return {"count": len(rows), "companies": [decoded(r) for r in rows]}

    async def task_scope(p):
        import ipaddress
        from deadfall.db.asset_normalize import scope_host

        tid, _ = await context()
        added, errors = [], {}
        for index, item in enumerate(p.get("entries") or p.get("scope") or p.get("items") or [p]):
            try:
                kind = item.get("kind")
                value = str(item.get("value") or item.get("domain") or item.get("net") or "").strip()
                if not value:
                    raise ValueError("scope value required")
                cid = domain = net = text = None
                if kind == "company":
                    cid = await pool().fetchval(
                        "SELECT id FROM companies WHERE id::text=$1 OR name=$1 ORDER BY id LIMIT 1", value
                    )
                    if not cid:
                        raise ValueError("company not found")
                elif kind in ("root_domain", "subdomain"):
                    domain = scope_host(value)
                elif kind in ("ip", "cidr"):
                    net = ipaddress.ip_network(value, strict=False)
                    kind = "ip" if net.num_addresses == 1 else "cidr"
                elif kind in ("icp", "keyword"):
                    text = value
                else:
                    raise ValueError("unsupported scope kind")
                async with pool().acquire() as conn, conn.transaction():
                    from deadfall.db.lifecycle import lock_task
                    from deadfall.db.intent_leases import assert_owner
                    await lock_task(conn, tid, shared=True)
                    await assert_owner(conn)
                    await conn.execute(
                        "INSERT INTO task_scope(task_id,kind,company_id,domain,net,value,source,reason) VALUES($1,$2,$3,$4,$5,$6,'agent',$7) ON CONFLICT DO NOTHING",
                        tid, kind, cid, domain, net, text, p.get("reason", ""))
                added.append(
                    {"kind": kind, "company_id": cid, "domain": domain, "net": str(net) if net else None, "value": text}
                )
            except (ValueError, TypeError) as exc:
                errors[str(index)] = str(exc)
        return {"added": added, **({"errors": errors} if errors else {})}

    async def company_scope(p):
        from deadfall.db.companies import write_scope

        cid = int(p.get("company_id") or company_id or 0)
        if p.get("company"):
            cid = await pool().fetchval(
                "INSERT INTO companies(name,logo) VALUES($1,$2) ON CONFLICT(name) DO UPDATE SET name=EXCLUDED.name RETURNING id",
                p["company"].strip(),
                p.get("logo"),
            )
        if not cid:
            raise ValueError("company or company_id required")
        items = p.get("scope") or p.get("items") or []
        if isinstance(items, str):
            items = [line.strip() for line in items.splitlines() if line.strip()]
        async with pool().acquire() as conn, conn.transaction():
            result = await write_scope(conn, cid, items, p.get("reason", ""))
            from deadfall.db.companies import reattribute

            await reattribute(conn)
            return {
                "company_id": cid,
                "added": result["scope_added"],
                "skipped": result["scope_skipped"],
                "invalid": result["scope_invalid"],
                "errors": result["scope_errors"],
            }

    async def credential(p):
        tid, _ = await context()
        if not p.get("domain") or not p.get("username"):
            raise ValueError("domain and username required")
        return decoded(
            await pool().fetchrow(
                "INSERT INTO task_credentials(task_id,domain,username,password,source,note) VALUES($1,$2,$3,$4,'agent',$5) "
                "ON CONFLICT(task_id,domain,username) DO UPDATE SET password=EXCLUDED.password,note=EXCLUDED.note RETURNING *",
                tid,
                p["domain"],
                p["username"],
                p.get("password", ""),
                p.get("note", ""),
            )
        )

    async def credentials(p):
        from deadfall.db.task_context import get_task_credentials

        tid, _ = await context()
        return await get_task_credentials(tid)

    async def insert_assets(p):
        from deadfall.agent.tools import _insert_asset

        async def one(item):
            data = dict(item)
            kind = data.get("type") or data.get("kind")
            value = data.get("value") or (data.get("url", "") if kind == "service" else
                                        next((data[k] for k in ("domain", "ip", "url", "app_name") if data.get(k)), ""))
            metadata = {k: v for k, v in data.items() if k not in ("kind", "type", "value", "intent_id")}
            result = json.loads(
                await _insert_asset(
                    {
                        "type": kind,
                        "value": value,
                        "metadata": metadata,
                        "intent_id": data.get("intent_id") or p.get("intent_id"),
                    },
                    exploration_id=str(exploration_id),
                    company_id=company_id,
                )
            )
            return result["asset"]["id"]

        results, errors = [], []
        for index, item in enumerate(p.get("assets") or [p]):
            try:
                ident = await one(item)
                results.append({"index": index, "id": ident, "type": item.get("type") or item.get("kind")})
            except (ValueError, TypeError) as exc:
                errors.append({"index": index, "error": str(exc)})
        return {"results": results, "errors": errors}

    async def finding(p):
        from deadfall.agent.tools import _insert_finding

        tid, eid = await context()
        ctx = current.get()
        return await _insert_finding(
            {**p, "intent_id": p.get("intent_id") or (ctx.intent_id if ctx else None)},
            exploration_id=str(eid),
            task_id=tid,
        )

    async def ingest(p, format):
        import asyncio
        from deadfall.agent.scan_ingest import open_output, parse

        await context()
        ctx = current.get()
        def read():
            with open_output(ctx.work_dir if ctx else "", p.get("path")) as file:
                return parse(file, format)
        result = await asyncio.to_thread(read)
        assets = await insert_assets({"assets": result.assets}) if result.assets else {"results": [], "errors": []}
        written = existing = 0
        errors = []
        for fact in result.facts:
            try:
                _, found = await create("fact", fact, deduplicate=True)
                existing += int(found)
                written += int(not found)
            except (ValueError, TypeError) as exc:
                if len(errors) < 20:
                    errors.append(str(exc))
        output = {**result.summary(), "format": format, "assets_written": len(assets["results"]),
                  "facts_written": written, "facts_existing": existing}
        if assets["errors"]:
            output["asset_errors"] = {"count": len(assets["errors"]), "first": assets["errors"][:20]}
        if errors:
            output["fact_errors"] = errors
        if format == "bbot":
            output.update(assets=assets, intel_facts=written, in_scope_not_asset=result.in_scope_not_asset,
                          skipped_lines=result.skipped)
        return output

    from deadfall.agent.scan_ingest import FORMATS
    from deadfall.db.coverage_ledger import OUTCOMES, record as record_coverage

    async def coverage(p):
        tid, _ = await context()
        ctx = current.get()
        return await record_coverage(tid, p, worker=ctx.agent_key if ctx else "agent",
                                     intent_id=ctx.intent_id if ctx else None)

    add("record_coverage", "Record the tested surface and risk class, including negative results. Missing evidence "
        "for no_issue_found, or missing reason for ruled_out/not_applicable, remains a coverage gap.",
        {"surface": STR, "risk_area": STR, "outcome": {"type": "string", "enum": list(OUTCOMES)},
         "evidence": STR, "reason": STR}, coverage, ("surface", "risk_area", "outcome"))
    add("ingest_bbot", "Ingest BBOT JSONL from the run working directory. Only typed scope_distance=0 assets "
        "are registered. Other events become third_party_intel facts, never scope. Free text is quoted data.",
        {"path": STR}, lambda p: ingest(p, "bbot"), ("path",))
    add("ingest_scan_output", "Ingest Nmap XML, Nuclei/httpx JSONL or ffuf JSON from a file under the run working "
        "directory. Returns bounded counters; preserves provenance and complete records from truncated files. "
        "Scanner matches are unverified facts, not findings. Re-ingestion is idempotent.",
        {"path": STR, "format": {"type": "string", "enum": list(FORMATS)}},
        lambda p: ingest(p, p.get("format")), ("format", "path"))

    async def expand(p):
        from deadfall.agent.graph_compactor import expand_digest

        row = await node(p.get("digest_id") or p.get("id"), ("digest",), inherited=True)
        result = await expand_digest(row["exploration_id"], row["id"])
        if row.get("inherited"):
            for item in [result["digest"], *result["members"]]:
                item.update(inherited=True, source_task_id=row["source_task_id"])
        return result

    node_props = {
        "summary": STR, "detail": STR, "evidence": STR, "confidence": STR, "intent_id": ID, "asset_ids": IDS,
        "activity_ids": IDS, "traffic_refs": TRAFFIC_REFS,
        "source": {"type": "string", "enum": list(SOURCES), "description": "Declared evidence source; defaults to inference."},
    }
    add(
        "record_fact",
        "Persist observed or inferred exploration conclusions and evidence only (use insert_assets for assets); tie tool_output facts to activity_ids or traffic_refs.",
        {**node_props, "facts": {"type": "array", "items": schema(node_props)}},
        facts,
    )
    from deadfall.agent.skill_policy import SELECTION_FIELDS

    intent_props = {"summary": STR, "asset_ids": IDS, "parent_ids": IDS, "priority": ID, **SELECTION_FIELDS}
    add(
        "add_intent",
        "Add concrete exploration directions with required_skills and skill_rationale, or an explicit no_skill_reason.",
        {**intent_props, "intents": {"type": "array", "items": schema(intent_props)}},
        intents,
    )

    async def set_skills(params):
        from deadfall.db.intent_skills import set_selection

        _, eid = await context()
        return await set_selection(eid, int(params["intent_id"]), params)

    add(
        "set_intent_skills",
        "Set or repair an intent's skill prerequisites. Reopens skill-blocked intents; rejects running workers.",
        {"intent_id": ID, **SELECTION_FIELDS},
        set_skills,
        ("intent_id", "required_skills"),
    )
    add("set_goals", "Add verifiable final goals to this task.", {"text": STR, "vulnclass": STR, "goals": ITEMS}, goals)
    add(
        "set_constraints",
        "Record explicit allow/deny operation constraints.",
        {"text": STR, "type": STR, "constraints": ITEMS},
        constraints,
    )
    add(
        "add_hint",
        "Record human strategic guidance for the planner.",
        {"text": STR, "hints": ITEMS, "asset_ids": IDS, "traffic_refs": TRAFFIC_REFS},
        hints,
    )
    for name, kind in (("list_goals", "goal"), ("list_facts", "fact"), ("list_findings", "finding")):

        async def run(p, kind=kind):
            return await listing(kind, p)

        add(name, f"List {kind} nodes with their current state and evidence.",
            {"limit": ID, **({"before": ID, "q": STR} if kind == "fact" else {})}, run)
    add(
        "prove_goal",
        "Link a fact/finding that proves a local goal and mark that goal met.",
        {"goal_id": ID, "evidence_id": ID, "reason": STR},
        prove,
        ("goal_id", "evidence_id"),
    )
    add(
        "goal_met",
        "Declare all task goals met; requires explicit supporting evidence.",
        {"reason": STR},
        complete,
        ("reason",),
    )
    add("graph_overview", "Read the current task graph, including direct-source evidence.", {}, overview)
    add("node_detail", "Read complete node payload and state.", {"node_id": ID}, detail, ("node_id",))
    add(
        "get_worker_trace",
        "Read worker step summaries, search q, or retrieve full detail for up to 5 step_ids.",
        {"intent_id": ID, "q": STR, "step_ids": IDS, "limit": ID},
        trace,
        ("intent_id",),
    )
    add(
        "get_worker_output",
        "Read the final or last-before-abort worker conclusion.",
        {"intent_id": ID},
        output,
        ("intent_id",),
    )
    add(
        "list_worker_traces",
        "List executed works with their intent IDs, summaries and states.",
        {"q": STR, "limit": ID},
        trace_index,
    )
    add(
        "search_all_worker_traces",
        "Search other works' steps in this task and its direct source tasks.",
        {"q": STR, "limit": ID},
        search_traces,
        ("q",),
    )
    for name, action in (("steer_work", "steer"), ("kill_work", "kill")):

        async def run(p, action=action):
            return await control(p, action)

        add(
            name,
            "Steer or stop an existing task intent.",
            {"intent_id": ID, "message": STR, "reason": STR},
            run,
            ("intent_id",),
        )
    add(
        "list_assets",
        "Search the asset library using DEADFALL asset DSL.",
        {"dsl": STR, "id": ID, "ids": IDS, "type": STR, "company_id": ID, "limit": ID, "offset": ID},
        assets,
    )
    add(
        "list_untested_assets",
        "Read task-scope coverage and assets not tested yet.",
        {"type": STR, "page": ID, "page_size": ID},
        untested,
    )
    add("list_companies", "List companies, attribution scopes, and asset counts.", {"search": STR}, companies)
    add(
        "add_task_scope",
        "Deliberately add assets/domains/IPs to the task testing scope.",
        {"entries": ITEMS, "kind": {"type": "string", "enum": ["root_domain", "subdomain", "ip", "cidr", "company", "icp", "keyword"]},
         "value": STR, "reason": STR},
        task_scope,
    )
    add(
        "add_company_scope",
        "Create/reuse a company and extend its attribution scope (one domain/IP/CIDR/keyword per line).",
        {"company": STR, "company_id": ID, "scope": STR, "reason": STR, "logo": STR},
        company_scope,
    )
    add(
        "save_task_credential",
        "Persist a test account for reuse by this task's workers.",
        {"domain": STR, "username": STR, "password": STR, "note": STR},
        credential,
        ("domain", "username"),
    )
    add("list_task_credentials", "Read reusable credentials assigned to this task.", {}, credentials)
    add(
        "insert_assets",
        "Persist discovered assets and their producing intent lineage.",
        {"assets": ITEMS, "type": STR, "domain": STR, "ip": STR, "url": STR, "intent_id": ID},
        insert_assets,
    )
    async def rec_hypothesis(p):
        from deadfall.db.ledgers import record_hypothesis

        tid, eid = await context()
        ctx = current.get()
        return await record_hypothesis(
            tid,
            eid,
            title=p.get("title", ""),
            statement=p.get("statement", ""),
            vulnclass=p.get("vulnclass", ""),
            target=p.get("target", ""),
            status=p.get("status", "open"),
            evidence_refs=p.get("evidence_refs"),
            capability_ids=p.get("capability_ids"),
            priority=int(p.get("priority") or 5),
            intent_id=p.get("intent_id") or (ctx.intent_id if ctx else None),
            origin=ctx.agent_key if ctx else "worker",
            hypothesis_id=p.get("id") or p.get("hypothesis_id"),
        )

    async def get_hypotheses(p):
        from deadfall.db.ledgers import list_hypotheses

        tid, _ = await context()
        return await list_hypotheses(tid, status=p.get("status"), limit=int(p.get("limit") or 50))

    async def rec_capability(p):
        from deadfall.db.ledgers import record_capability

        tid, eid = await context()
        ctx = current.get()
        return await record_capability(
            tid,
            eid,
            name=p.get("name", ""),
            kind=p.get("kind", "access"),
            scope=p.get("scope", ""),
            detail=p.get("detail", ""),
            evidence_refs=p.get("evidence_refs"),
            active=bool(p.get("active", True)),
            intent_id=p.get("intent_id") or (ctx.intent_id if ctx else None),
            origin=ctx.agent_key if ctx else "worker",
            capability_id=p.get("id") or p.get("capability_id"),
        )

    async def get_capabilities(p):
        from deadfall.db.ledgers import list_capabilities

        tid, _ = await context()
        return await list_capabilities(tid, active_only=bool(p.get("active_only", True)), limit=int(p.get("limit") or 50))

    from deadfall.db.ledgers import HYPOTHESIS_STATUSES, CAPABILITY_KINDS

    add(
        "record_hypothesis",
        "Create or update a structured exploitation hypothesis (open, testing, confirmed, refuted, superseded) for chained exploitation.",
        {
            "id": ID,
            "title": STR,
            "statement": STR,
            "vulnclass": STR,
            "target": STR,
            "status": {"type": "string", "enum": list(HYPOTHESIS_STATUSES)},
            "evidence_refs": ITEMS,
            "capability_ids": IDS,
            "priority": ID,
            "intent_id": ID,
        },
        rec_hypothesis,
    )
    add(
        "list_hypotheses",
        "List task exploitation hypotheses with status, target, and linked capabilities.",
        {"status": {"type": "string", "enum": list(HYPOTHESIS_STATUSES)}, "limit": ID},
        get_hypotheses,
    )
    add(
        "record_capability",
        "Record or update a concrete capability gained during testing (credential, session, access, code_exec, file_read, ssrf, info_leak).",
        {
            "id": ID,
            "name": STR,
            "kind": {"type": "string", "enum": list(CAPABILITY_KINDS)},
            "scope": STR,
            "detail": STR,
            "evidence_refs": ITEMS,
            "active": {"type": "boolean"},
            "intent_id": ID,
        },
        rec_capability,
    )
    add(
        "list_capabilities",
        "List gained capabilities available for chained exploitation in this task.",
        {"active_only": {"type": "boolean"}, "limit": ID},
        get_capabilities,
    )
    async def knowledge(p):
        from dataclasses import asdict
        from deadfall.knowledge import default as knowledge_pack

        pack = knowledge_pack()
        source = str(p.get("source") or "").strip().lower()
        query = str(p.get("query") or "").strip()
        limit = int(p.get("limit") or 5)
        if not source:
            return {
                "sources": [asdict(pack.source_info(name)) for name in pack.source_names() if pack.source_info(name)],
            }
        entries, total = pack.search(source, query, limit=limit)
        info = pack.source_info(source)
        return {
            "source": source,
            "query": query,
            "total": total,
            "returned": len(entries),
            "entries": entries,
            "attribution": asdict(info) if info else None,
        }

    add(
        "knowledge_lookup",
        "Look up authoritative security taxonomy entries by ID or keywords from the bundled MITRE ATT&CK (attack), OWASP WSTG (wstg), or MITRE CWE (cwe) pack.",
        {
            "source": {"type": "string", "enum": ["attack", "wstg", "cwe"], "description": "Taxonomy source (omit to list sources)."},
            "query": STR,
            "limit": ID,
        },
        knowledge,
    )
    add(
        "report_finding",
        "Persist a supported security finding and evidence.",
        {
            "vulnclass": STR,
            "name": STR,
            "severity": STR,
            "summary": STR,
            "evidence": STR,
            "counterevidence": STR,
            "confidence_rationale": STR,
            "asset_ids": IDS,
            "intent_id": ID,
            "traffic_refs": TRAFFIC_REFS,
            "evidence_hint_id": ID,
        },
        finding,
        ("name", "evidence"),
    )
    async def request_network_scope(params):
        from deadfall.guard.egress_grants import classify_target_entry, is_target_granted

        raw_targets = params.get("targets") or []
        if not isinstance(raw_targets, list) or not 1 <= len(raw_targets) <= 10:
            raise ValueError("targets must be a list of 1 to 10 hostnames, IPs, CIDRs, or URLs")
        reason = str(params.get("reason") or "").strip()[:500]
        if not reason:
            raise ValueError("reason is required when requesting network scope")

        tid, _eid = await context()
        _ctx = current.get()
        requester = getattr(_ctx, "agent_key", "") or "agent"
        existing_rows = await pool().fetch(
            "SELECT * FROM task_egress_grants WHERE task_id = $1 AND status = 'approved'",
            tid,
        )
        approved = [decoded(r) for r in existing_rows]

        already_granted: list[dict[str, str]] = []
        pending_created: list[dict] = []
        for raw in raw_targets:
            kind, value = classify_target_entry(str(raw))
            hit = is_target_granted(
                approved,
                host=value if kind in ("domain", "domain_suffix") else "",
                ip=value if kind == "ip" else "",
            )
            if hit:
                already_granted.append({"kind": kind, "value": value, "grant_id": str(hit["id"])})
                continue
            existing_pending = await pool().fetchrow(
                "SELECT id FROM task_egress_grants WHERE task_id=$1 AND kind=$2 AND value=$3 AND status='pending'",
                tid,
                kind,
                value,
            )
            if existing_pending:
                pending_created.append({"id": existing_pending["id"], "kind": kind, "value": value, "status": "pending"})
                continue
            row = await pool().fetchrow(
                "INSERT INTO task_egress_grants(task_id, kind, value, status, note, requested_by) "
                "VALUES($1, $2, $3, 'pending', $4, $5) RETURNING id, kind, value, status",
                tid,
                kind,
                value,
                reason,
                requester,
            )
            pending_created.append(dict(row))

        return {
            "task_id": tid,
            "already_granted": already_granted,
            "pending_approval": pending_created,
            "message": (
                "All requested targets are already granted."
                if not pending_created
                else f"Submitted {len(pending_created)} network scope request(s) for operator approval without touching the network."
            ),
        }

    add(
        "request_network_scope",
        "Proactively request operator approval for additional network scope (domains, IPs, CIDRs, or URLs) before making outbound connections.",
        {
            "targets": {
                "type": "array",
                "items": STR,
                "minItems": 1,
                "maxItems": 10,
                "description": "Hostnames, wildcard domains (*.example.com), IPs, CIDRs, or URLs to request.",
            },
            "reason": {
                "type": "string",
                "description": "Concise security rationale explaining why this network scope is needed.",
            },
        },
        request_network_scope,
        ("targets", "reason"),
    )
    add(
        "expand_digest",
        "Read a cold graph digest and restore its original member nodes.",
        {"digest_id": ID},
        expand,
        ("digest_id",),
    )
