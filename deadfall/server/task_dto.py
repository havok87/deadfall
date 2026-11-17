from deadfall.db.connection import pool
from deadfall.db.records import decoded


async def task_dto(task):
    result = decoded(task)
    ident, eid = task["id"], task["exploration_id"]
    result["id"] = str(ident)
    result["pinned"] = task["pinned_at"] is not None
    result["created_unix"] = int(task["created_at"].timestamp())
    result["completed_unix"] = int(task["completed_at"].timestamp()) if task["completed_at"] else 0
    result["completed_at"] = task["completed_at"].isoformat() if task["completed_at"] else ""
    result["last_activity_unix"] = int(
        await pool().fetchval(
            "SELECT coalesce(extract(epoch FROM max(created_at)),0)::bigint FROM activity WHERE exploration_id=$1", eid
        )
    )
    result["goals_total"] = await pool().fetchval(
        "SELECT count(*) FROM exploration_nodes WHERE exploration_id=$1 AND kind='goal'", eid
    )
    result["goals_met"] = await pool().fetchval(
        "SELECT count(*) FROM exploration_nodes WHERE exploration_id=$1 AND kind='goal' AND state='met'", eid
    )
    result["in_flight"] = await pool().fetchval(
        "SELECT count(*) FROM exploration_nodes WHERE exploration_id=$1 AND kind='intent' AND state='running'", eid
    )
    severities = {
        r["severity"]: r["count"]
        for r in await pool().fetch(
            "SELECT severity,count(*) AS count FROM findings WHERE task_id=$1 GROUP BY severity", ident
        )
    }
    result["findings"] = {s: severities.get(s, 0) for s in ("critical", "high", "medium", "low")}
    result["tokens"] = dict(
        await pool().fetchrow(
            "SELECT coalesce(sum(input_tokens),0) AS input_tokens,coalesce(sum(output_tokens),0) AS output_tokens,coalesce(sum(cache_read),0) AS cache_read_tokens,coalesce(sum(cache_write),0) AS cache_write_tokens FROM llm_usage WHERE task_id=$1",
            str(ident),
        )
    )
    from deadfall.db.task_context import task_chain_snapshot, model_chain_state

    chain_task, chain = await task_chain_snapshot(ident)
    result["llm_profile_ids"] = [r["profile_id"] for r in chain]
    chain_state = model_chain_state(chain_task, chain)
    result["llm_failover_state"] = chain_state["state"]
    result["llm_failover_reason"] = chain_state["failover_reason"]
    result["source_task_ids"] = [
        str(r["source_task_id"])
        for r in await pool().fetch(
            "SELECT source_task_id FROM task_relations WHERE task_id=$1 ORDER BY source_task_id", ident
        )
    ]
    blocker = await pool().fetchval(
        "SELECT t.id FROM task_relations r JOIN tasks t ON t.id=r.task_id "
        "WHERE r.source_task_id=$1 AND t.deleted_at IS NULL AND t.archived_at IS NULL "
        "ORDER BY t.id LIMIT 1", ident)
    if blocker is not None:
        result["archive_blocked_by_task_id"] = str(blocker)
    result["company_ids"] = [
        r["company_id"]
        for r in await pool().fetch("SELECT company_id FROM task_scope WHERE task_id=$1 AND kind='company'", ident)
    ]
    if task["category_id"]:
        result["category_name"] = await pool().fetchval(
            "SELECT name FROM task_categories WHERE id=$1", task["category_id"]
        )
    return result


def goal_dto(row):
    node = decoded(row)
    return {
        "id": str(node["id"]),
        "text": node["payload"].get("text", node["payload"].get("description", "")),
        "vulnclass": node["payload"].get("vulnclass", ""),
        "state": node["state"],
        "origin": node["origin"],
        "created_at": node["created_at"],
    }
