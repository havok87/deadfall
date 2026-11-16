"""Delete exclusively owned descendants without losing token metering."""

from datetime import timezone

from deadfall.db.connection import pool
from deadfall.db.records import insert


def exclusive_nodes(root, nodes, edges):
    protected = {n["id"] for n in nodes if n["kind"] == "goal" or n["kind"] == "fact" and n["state"] == "origin"}
    retired = {n["id"] for n in nodes if n["kind"] == "digest" and n["state"] != "active"}
    parents, down = {}, {}
    for edge in edges:
        if edge["rel"] == "covers" and edge["src_id"] in retired:
            continue
        parents.setdefault(edge["dst_id"], set()).add(edge["src_id"])
        if edge["rel"] in ("yields", "derived_from", "spawns"):
            down.setdefault(edge["src_id"], set()).add(edge["dst_id"])
    deleted = {root}
    while True:
        extra = {
            dst
            for src in deleted
            for dst in down.get(src, ())
            if dst not in protected and parents.get(dst, set()) <= deleted
        }
        if extra <= deleted:
            return deleted
        deleted |= extra


async def hard_delete(exploration_id, intent_id):
    from deadfall.agent.worker_control import stop
    from deadfall.server.routes_side_questions import cancel

    nodes = await pool().fetch("SELECT id,kind,state FROM exploration_nodes WHERE exploration_id=$1", exploration_id)
    edges = await pool().fetch(
        "SELECT src_id,dst_id,rel FROM exploration_edges WHERE exploration_id=$1", exploration_id
    )
    candidates = exclusive_nodes(intent_id, nodes, edges)
    for node in nodes:
        if node["id"] in candidates and node["kind"] == "intent":
            await stop(node["id"])
    for row in await pool().fetch(
        """SELECT r.id FROM side_question_requests r JOIN side_question_sessions s USING(session_key)
        WHERE s.intent_id=ANY($1::bigint[]) AND r.status='running'""",
        list(candidates),
    ):
        await cancel(row["id"])
    async with pool().acquire() as conn, conn.transaction():
        task_id = await conn.fetchval("SELECT id FROM tasks WHERE exploration_id=$1", exploration_id)
        if task_id:
            from deadfall.db.lifecycle import lock_task

            await lock_task(conn, task_id)
        nodes = await conn.fetch(
            "SELECT id,kind,state FROM exploration_nodes WHERE exploration_id=$1 FOR UPDATE", exploration_id
        )
        if not any(n["id"] == intent_id and n["kind"] == "intent" for n in nodes):
            raise ValueError("intent not found")
        edges = await conn.fetch(
            "SELECT src_id,dst_id,rel FROM exploration_edges WHERE exploration_id=$1", exploration_id
        )
        deleted = exclusive_nodes(intent_id, nodes, edges)
        counts = {"intents": 0, "facts": 0, "findings": 0, "activities": 0}
        token_keys = ("input_tokens", "output_tokens", "cache_read_tokens", "cache_write_tokens")
        for node in nodes:
            if node["id"] not in deleted:
                continue
            key = {"intent": "intents", "fact": "facts", "finding": "findings"}.get(node["kind"])
            if key:
                counts[key] += 1
            if node["kind"] == "intent":
                frames = await conn.fetch(
                    "SELECT * FROM activity WHERE exploration_id=$1 AND node_id=$2 ORDER BY id",
                    exploration_id,
                    node["id"],
                )
                buckets, pending, pending_at = {}, None, None

                def accumulate(at, usage):
                    day = at.astimezone(timezone.utc).replace(hour=0, minute=0, second=0, microsecond=0)
                    bucket = buckets.setdefault(day, dict.fromkeys(token_keys, 0))
                    for field in token_keys:
                        bucket[field] += usage.get(field) or 0

                for frame in frames:
                    if frame["kind"] not in ("usage", "result"):
                        continue
                    usage = {k: frame[k] for k in token_keys}
                    if frame["kind"] == "usage":
                        if any(v is not None for v in usage.values()):
                            pending, pending_at = usage, frame["created_at"]
                    else:
                        accumulate(
                            frame["created_at"],
                            {k: usage[k] if usage[k] is not None else (pending or {}).get(k, 0) for k in token_keys},
                        )
                        pending = None
                if pending:
                    accumulate(pending_at, pending)
                status = await conn.execute(
                    "DELETE FROM activity WHERE exploration_id=$1 AND node_id=$2", exploration_id, node["id"]
                )
                counts["activities"] += int(status.split()[-1])
                for day, usage in buckets.items():
                    if not any(usage.values()):
                        continue
                    await insert(
                        "activity",
                        {
                            "exploration_id": exploration_id,
                            "worker": "token-ledger",
                            "kind": "result",
                            "summary": f"Token metering for cancelled intent #{node['id']}",
                            "metadata": {
                                "cancelled_intent_id": node["id"],
                                "token_rollup": True,
                                "token_day": day.date().isoformat(),
                            },
                            "created_at": day,
                            **usage,
                        },
                        connection=conn,
                    )
                await conn.execute("DELETE FROM side_question_sessions WHERE intent_id=$1", node["id"])
        await conn.execute("DELETE FROM findings WHERE node_id=ANY($1::bigint[])", list(deleted))
        await conn.execute(
            "DELETE FROM exploration_nodes WHERE exploration_id=$1 AND id=ANY($2::bigint[])",
            exploration_id,
            list(deleted),
        )
        return counts
