"""Skill usage summaries shared by the library and cold task archives."""

from datetime import datetime

from deadfall.db.connection import pool
from deadfall.db.records import decoded


def summarize(rows, *, found=True):
    buckets = {}
    for row in rows:
        if row["found"] != found:
            continue
        item = buckets.setdefault(
            row["skill"],
            {
                "skill": row["skill"],
                "calls": 0,
                "tasks": set(),
                "agents": set(),
                "last_used": None,
            },
        )
        item["calls"] += 1
        if row.get("task_id"):
            item["tasks"].add(row["task_id"])
        if row.get("agent_key"):
            item["agents"].add(row["agent_key"])
        if item["last_used"] is None or row["ts"] > item["last_used"]:
            item["last_used"] = row["ts"]
    return [
        {**item, "tasks": len(item["tasks"]) if found else 0, "agents": sorted(item["agents"])}
        for item in buckets.values()
    ]


async def stats(*, found=True):
    rows = await pool().fetch(
        """SELECT skill,count(*) AS calls,
        count(DISTINCT NULLIF(task_id,0)) AS tasks,
        coalesce(array_agg(DISTINCT agent_key ORDER BY agent_key)
            FILTER(WHERE coalesce(agent_key,'')<>''), ARRAY[]::text[]) AS agents,
        max(ts) AS last_used FROM skill_usage WHERE found=$1 GROUP BY skill""",
        found,
    )
    buckets = {r["skill"]: dict(r) for r in rows}
    archives = await pool().fetch(
        """SELECT a.aggregate_stats FROM task_archives a JOIN tasks t ON t.id=a.task_id
        WHERE t.archived_at IS NOT NULL"""
    )
    for archive in archives:
        aggregate = decoded(archive)["aggregate_stats"]
        cold = aggregate.get("skill_stats" if found else "missing_skill_stats", [])
        if found and not cold:
            cold = [{"skill": name, "calls": calls, "tasks": 1} for name, calls in aggregate.get("skills", {}).items()]
        for row in cold:
            item = buckets.setdefault(
                row["skill"],
                {
                    "skill": row["skill"],
                    "calls": 0,
                    "tasks": 0,
                    "agents": [],
                    "last_used": None,
                },
            )
            item["calls"] += row["calls"]
            item["tasks"] += row.get("tasks", 0)
            item["agents"] = sorted(set(item["agents"]) | set(row.get("agents") or []))
            timestamp = row.get("last_used")
            if isinstance(timestamp, str):
                timestamp = datetime.fromisoformat(timestamp.replace("Z", "+00:00"))
            if timestamp and (item["last_used"] is None or timestamp > item["last_used"]):
                item["last_used"] = timestamp
    return sorted(buckets.values(), key=lambda r: (-r["calls"], r["skill"]))
