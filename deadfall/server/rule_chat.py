"""Human steering commands usable when no model is configured."""

from fastapi import HTTPException
from deadfall.db.connection import pool
from deadfall.db.records import insert
from deadfall.db.lifecycle import lock_task


async def respond(task_row, original_text, main_seg=0):
    from deadfall.server.engine import get_engine

    text = original_text.strip()
    command, _, remainder = text.partition(" ")
    command = command.casefold()
    remainder = remainder.strip()
    if command in ("intent", "hint") and (not remainder or len(remainder) > 16000):
        raise HTTPException(400, "intent/hint text must contain 1–16000 characters")
    tid, eid = task_row["id"], task_row["exploration_id"]

    async def persist(conn, task):
        if command in ("intent", "hint"):
            node = await insert("exploration_nodes", {
                "exploration_id": eid, "kind": command, "state": "open" if command == "intent" else "active",
                "priority": 9 if command == "intent" else 0, "origin": "human",
                "payload": {"text": remainder},
            }, connection=conn)
            if command == "intent":
                root = await conn.fetchval("SELECT id FROM exploration_nodes WHERE exploration_id=$1 AND kind='fact' AND state='origin' ORDER BY id LIMIT 1", eid)
                if root:
                    await conn.execute("INSERT INTO exploration_edges(exploration_id,src_id,dst_id,rel) VALUES($1,$2,$3,'spawns')", eid, root, node["id"])
            else:
                from deadfall.db.agent_events import emit
                await emit("hint", tid, {"ids": [node["id"]], "origin": "human"}, connection=conn)
            from deadfall.notify.events import emit_exploration_broadcast

            await emit_exploration_broadcast(
                conn,
                exploration_id=eid,
                node_id=node["id"],
                node_kind=command,
                state="open" if command == "intent" else "active",
                payload={"text": remainder},
                origin="human",
                task_id=tid,
                task_name=task.get("name", "") if task else "",
            )
            reply = ("Injected one high-priority intent: " if command == "intent" else "Hint recorded; the planner will read it next time: ") + remainder
        else:
            counts = await conn.fetchrow(
                "SELECT (SELECT count(*) FROM assets WHERE $1=ANY(task_ids)) AS assets,"
                "(SELECT count(*) FROM exploration_nodes WHERE exploration_id=$2 AND kind='intent' AND state IN ('open','running')) AS intents,"
                "(SELECT count(*) FROM findings WHERE task_id=$1) AS findings", tid, eid)
            reply = f"(rule mode, no LLM configured) Assets {counts['assets']}, open intents {counts['intents']}, findings {counts['findings']}.\nAvailable commands: intent …, hint …"
        for kind, message in (("user", original_text), ("assistant", reply)):
            await insert("activity", {"exploration_id": eid, "worker": "mainagent", "main_seg": main_seg,
                                     "kind": kind, "summary": message, "detail": message}, connection=conn)
        return reply

    if command in ("intent", "hint"):
        result = await get_engine().start_task(tid, mutation=persist)
        reply = result["mutation"]
    else:
        async with pool().acquire() as conn, conn.transaction():
            task = await lock_task(conn, tid)
            reply = await persist(conn, task)
    return {"status": "completed", "mode": "rule", "reply": reply, "text": reply}
