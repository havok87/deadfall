"""Cold graph maintenance and reversible, model-generated digest nodes."""

from __future__ import annotations

import asyncio
import hashlib
import json
import logging
import time

from deadfall.agent.graph_nodes import hydrate, payload
from deadfall.db.connection import pool

log = logging.getLogger("deadfall.agent.graph_compactor")
_running = {}
_last_run = {}


def classify(nodes, edges):
    by_id = {n["id"]: n for n in nodes if n["kind"] != "digest"}
    parents, children = {}, {}
    for edge in edges:
        a, b = edge["src_id"], edge["dst_id"]
        if edge["rel"] == "covers" or a not in by_id or b not in by_id:
            continue
        parents.setdefault(b, set()).add(a)
        children.setdefault(a, set()).add(b)
    live = {n["id"] for n in by_id.values() if n["kind"] == "intent" and n["state"] in ("open", "running", "paused")}
    hot, stack = set(), list(live)
    while stack:
        ident = stack.pop()
        if ident not in hot:
            hot.add(ident)
            stack.extend(parents.get(ident, ()))
    for ident in live:
        hot.update(children.get(ident, ()))
    cold = {n["id"] for n in by_id.values() if n["kind"] in ("intent", "fact") and n["id"] not in hot}
    return cold, parents, children


def groups(eligible, parents, children):
    components = []
    remaining = set(eligible)
    while remaining:
        found, stack = set(), [next(iter(remaining))]
        while stack:
            ident = stack.pop()
            if ident not in remaining:
                continue
            remaining.remove(ident)
            found.add(ident)
            stack.extend((parents.get(ident, set()) | children.get(ident, set())) & remaining)
        components.append(found)
    singles = {next(iter(c)) for c in components if len(c) == 1}
    output = [c for c in components if len(c) > 1]
    # Rescue otherwise isolated cold siblings without merging established blocks.
    while singles:
        block, pending = set(), [singles.pop()]
        while pending:
            ident = pending.pop()
            block.add(ident)
            siblings = {s for p in parents.get(ident, ()) for s in children.get(p, ())} & singles
            singles.difference_update(siblings)
            pending.extend(siblings)
        if len(block) >= 2:
            output.append(block)
    return [(sorted(block), sorted(set().union(*(parents.get(i, set()) for i in block)) - block)) for block in output]


async def _graph(eid, conn=None):
    db = conn or pool()
    nodes = [dict(r) for r in await db.fetch("SELECT * FROM exploration_nodes WHERE exploration_id=$1", eid)]
    edges = [dict(r) for r in await db.fetch("SELECT * FROM exploration_edges WHERE exploration_id=$1", eid)]
    return nodes, edges


async def on_planner_round(eid, provider, *, round_no=None, minor_threshold=20, major_threshold=8, cooldown=60):
    """Maintain synchronously; compress outside the planner's critical path."""
    db = pool()
    round_no = (
        round_no if round_no is not None else await db.fetchval("SELECT round_no FROM explorations WHERE id=$1", eid)
    )
    nodes, edges = await _graph(eid)
    cold, _, _ = classify(nodes, edges)
    to_mark: list[int] = []
    to_clear: list[int] = []
    for row in nodes:
        if row["kind"] not in ("intent", "fact"):
            continue
        stamp = row["cold_since_round"]
        desired = (stamp if stamp is not None else round_no) if row["id"] in cold else None
        if stamp != desired:
            if desired is not None:
                to_mark.append(row["id"])
            else:
                to_clear.append(row["id"])
            row["cold_since_round"] = desired
    if to_mark:
        await db.execute("UPDATE exploration_nodes SET cold_since_round=$2 WHERE id=ANY($1::bigint[])", to_mark, round_no)
    if to_clear:
        await db.execute("UPDATE exploration_nodes SET cold_since_round=NULL WHERE id=ANY($1::bigint[])", to_clear)
    eligible = {
        n["id"]
        for n in nodes
        if n["id"] in cold and n["cold_since_round"] is not None and round_no - n["cold_since_round"] >= 6
    }
    active = {n["id"] for n in nodes if n["kind"] == "digest" and n["state"] == "active"}
    covered = {e["dst_id"] for e in edges if e["rel"] == "covers" and e["src_id"] in active}
    major = len(active) >= major_threshold
    if len(eligible - covered) < minor_threshold and not major:
        return
    if eid in _running or time.monotonic() - _last_run.get(eid, 0) < cooldown:
        return

    async def run():
        try:
            await asyncio.wait_for(fold(eid, provider, major=major), timeout=300)
        except Exception:
            log.warning("cold graph compression failed for exploration %s", eid, exc_info=True)
        finally:
            _last_run[eid] = time.monotonic()
            _running.pop(eid, None)

    _running[eid] = asyncio.create_task(run())


async def fold(eid, provider, *, major=False):
    round_no = await pool().fetchval("SELECT round_no FROM explorations WHERE id=$1", eid)
    nodes, edges = await _graph(eid)
    by_id = {n["id"]: n for n in nodes}
    cold, parents, children = classify(nodes, edges)
    eligible = {
        n["id"]
        for n in nodes
        if n["id"] in cold and n["cold_since_round"] is not None and round_no - n["cold_since_round"] >= 6
    }
    active = {n["id"]: n for n in nodes if n["kind"] == "digest" and n["state"] == "active"}
    covered = {e["dst_id"] for e in edges if e["rel"] == "covers" and e["src_id"] in active}
    targets = eligible if major else eligible - covered
    for members, anchors in groups(targets, parents, children):
        signature = hashlib.sha256(json.dumps([(i, by_id[i]["content_version"]) for i in members]).encode()).hexdigest()
        existing = next((n for n in active.values() if payload(n).get("signature") == signature), None)
        if existing:
            continue
        from deadfall.agent.run_context import scope
        from deadfall.agent.untrusted import Envelope, system_tail

        task_id = await pool().fetchval("SELECT id FROM tasks WHERE exploration_id=$1 LIMIT 1", eid)
        budget_ledger = None
        if task_id:
            try:
                from deadfall.server.engine import get_engine

                budget_ledger = get_engine().budget_for(task_id)
            except Exception:
                budget_ledger = None

        with scope(
            agent_key="compactor",
            session_id=f"exp{eid}-compactor",
            task_id=task_id,
            exploration_id=eid,
            budget_ledger=budget_ledger,
        ):
            env = Envelope()
            content = json.dumps(
                {"members": [hydrate(by_id[i]) for i in members], "anchors": [hydrate(by_id[i]) for i in anchors]},
                default=str,
            )
            parts = []
            async for chunk in provider.complete(
                [{"role": "user", "content": env.intro() + env.wrap("digest_members", content)}],
                system=system_tail("Compress these settled exploration nodes into a concise digest. Preserve node IDs, conclusions, confidence, source, origin, failed approaches and evidence. Anchors are context only. Do not invent conclusions.", "compactor"),
                tools=None,
            ):
                parts.append(chunk.delta_text or "")
        body = "".join(parts).strip()
        if not body:
            continue
        async with pool().acquire() as conn, conn.transaction():
            # Re-check liveness and versions after the model call. Any revival
            # invalidates this block; original records are never deleted.
            await conn.fetch("SELECT id FROM exploration_nodes WHERE id=ANY($1::bigint[]) FOR UPDATE", members)
            current, current_edges = await _graph(eid, conn)
            now_cold, _, _ = classify(current, current_edges)
            current_by_id = {n["id"]: n for n in current}
            if any(
                i not in now_cold or current_by_id[i]["content_version"] != by_id[i]["content_version"] for i in members
            ):
                continue
            prior = {
                e["src_id"]
                for e in current_edges
                if e["rel"] == "covers" and e["dst_id"] in members and e["src_id"] in active
            }
            generation = max([payload(active[i]).get("generation", 0) for i in prior] or [0]) + 1
            data = {
                "body": body,
                "member_ids": {
                    "facts": [i for i in members if by_id[i]["kind"] == "fact"],
                    "intents": [i for i in members if by_id[i]["kind"] == "intent"],
                },
                "anchor_ids": anchors,
                "generation": generation,
                "signature": signature,
            }
            ident = await conn.fetchval(
                "INSERT INTO exploration_nodes(exploration_id,kind,state,payload,origin) VALUES($1,'digest','active',$2,'compactor') RETURNING id",
                eid,
                json.dumps(data),
            )
            for member in members:
                await conn.execute(
                    "INSERT INTO exploration_edges(exploration_id,src_id,dst_id,rel) VALUES($1,$2,$3,'covers')",
                    eid,
                    ident,
                    member,
                )
            if prior:
                await conn.execute(
                    "UPDATE exploration_nodes SET state='superseded' WHERE id=ANY($1::bigint[])", list(prior)
                )
                await conn.execute(
                    "DELETE FROM exploration_edges WHERE src_id=ANY($1::bigint[]) AND rel='covers'", list(prior)
                )
            from deadfall.notify.events import emit_exploration_broadcast

            await emit_exploration_broadcast(
                conn,
                exploration_id=eid,
                node_id=ident,
                node_kind="digest",
                state="active",
                payload=data,
                origin="compactor",
                asset_ids=anchors,
            )


async def expand_digest(eid, ident):
    row = await pool().fetchrow(
        "SELECT * FROM exploration_nodes WHERE id=$1 AND exploration_id=$2 AND kind='digest'", ident, eid
    )
    if not row:
        raise ValueError("digest not found")
    members = await pool().fetch(
        "SELECT n.* FROM exploration_nodes n JOIN exploration_edges e ON e.dst_id=n.id WHERE e.exploration_id=$1 AND e.src_id=$2 AND e.rel='covers' ORDER BY n.id",
        eid,
        ident,
    )
    return {"digest": hydrate(dict(row)), "members": [hydrate(dict(r)) for r in members]}


async def planning_view(graph):
    if not str(graph.exploration_id).isdigit():
        return vars(graph)
    eid = int(graph.exploration_id)
    rows = await pool().fetch(
        "SELECT * FROM exploration_nodes WHERE exploration_id=$1 AND kind='digest' AND state='active'", eid
    )
    nodes, edges = await _graph(eid)
    cold, _, _ = classify(nodes, edges)
    by_id = {n["id"]: n for n in nodes}
    valid, covered = [], set()
    for row in rows:
        members = sorted({edge["dst_id"] for edge in edges if edge["src_id"] == row["id"] and edge["rel"] == "covers"})
        signature = hashlib.sha256(
            json.dumps([(i, by_id[i]["content_version"]) for i in members if i in by_id]).encode()
        ).hexdigest()
        if not set(members) <= cold or signature != payload(dict(row)).get("signature"):
            async with pool().acquire() as conn, conn.transaction():
                await conn.execute("UPDATE exploration_nodes SET state='superseded' WHERE id=$1", row["id"])
                await conn.execute("DELETE FROM exploration_edges WHERE src_id=$1 AND rel='covers'", row["id"])
            continue
        valid.append(row)
        covered.update(members)
    from deadfall.db.coverage_ledger import load as load_coverage, planner_view
    from deadfall.agent.run_context import current

    task = await pool().fetchrow("SELECT id,coverage_enabled FROM tasks WHERE exploration_id=$1 ORDER BY id LIMIT 1", eid)
    coverage = {}
    if task and task["coverage_enabled"]:
        ctx = current.get()
        coverage["coverage_ledger"] = planner_view(await load_coverage(task["id"]), wrapup=bool(ctx and ctx.budget_wrapup))
    view = {
        **vars(graph),
        **coverage,
        "facts": [n for n in graph.facts if n.get("id") not in covered],
        "intents": [n for n in graph.intents if n.get("id") not in covered],
        "digests": [hydrate(dict(r)) for r in valid],
    }
    from deadfall.agent.planner_context import bounded

    return bounded(view)


async def shutdown():
    jobs = list(_running.values())
    for job in jobs:
        job.cancel()
    await asyncio.gather(*jobs, return_exceptions=True)
    _running.clear()
