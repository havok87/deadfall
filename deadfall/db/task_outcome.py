"""Task outcome query ported from upstream db/task_outcome.go."""

from deadfall.db.connection import pool

SQL = """
        SELECT t.id, t.status,
               COALESCE(t.category_id,0), COALESCE(t.company_id,0),
               COALESCE(f.total,0), COALESCE(f.confirmed,0), COALESCE(f.open,0),
               COALESCE(f.false_positive,0), COALESCE(f.duplicate,0),
               COALESCE(f.critical,0), COALESCE(f.high,0),
               COALESCE(f.medium,0), COALESCE(f.low,0),
               COALESCE(r.reproduced,0), COALESCE(r.fixed,0), COALESCE(r.inconclusive,0),
               COALESCE(a.input_tokens,0), COALESCE(a.output_tokens,0),
               COALESCE(a.cache_read_tokens,0), COALESCE(a.cache_write_tokens,0),
               COALESCE(tu.calls,0), COALESCE(su.misses,0),
               GREATEST(0, EXTRACT(EPOCH FROM
                   (COALESCE(t.completed_at, now()) - COALESCE(t.first_run_at, t.created_at)))::bigint)
        FROM tasks t
        LEFT JOIN LATERAL (
            SELECT COUNT(*) AS total,
                   COUNT(*) FILTER (WHERE status IN ('confirmed','resolved','fixed')) AS confirmed,
                   COUNT(*) FILTER (WHERE status IN ('pending','in_progress'))       AS open,
                   COUNT(*) FILTER (WHERE status='false_positive')                   AS false_positive,
                   COUNT(*) FILTER (WHERE status='duplicate')                        AS duplicate,
                   COUNT(*) FILTER (WHERE status IN ('confirmed','resolved','fixed') AND severity='critical') AS critical,
                   COUNT(*) FILTER (WHERE status IN ('confirmed','resolved','fixed') AND severity='high')     AS high,
                   COUNT(*) FILTER (WHERE status IN ('confirmed','resolved','fixed') AND severity='medium')   AS medium,
                   COUNT(*) FILTER (WHERE status IN ('confirmed','resolved','fixed') AND severity='low')      AS low
            FROM findings
            WHERE task_id=t.id
        ) f ON true
        LEFT JOIN LATERAL (
            SELECT COUNT(*) FILTER (WHERE fr.verdict='reproduced')   AS reproduced,
                   COUNT(*) FILTER (WHERE fr.verdict='fixed')        AS fixed,
                   COUNT(*) FILTER (WHERE fr.verdict='inconclusive') AS inconclusive
            FROM finding_retests fr
            JOIN findings f2 ON f2.id=fr.finding_id
            WHERE f2.task_id=t.id
        ) r ON true
        LEFT JOIN LATERAL (
            SELECT SUM(input_tokens) AS input_tokens,
                   SUM(output_tokens) AS output_tokens,
                   SUM(cache_read_tokens) AS cache_read_tokens,
                   SUM(cache_write_tokens) AS cache_write_tokens
            FROM activity
            WHERE exploration_id=t.exploration_id AND kind='result'
        ) a ON true
        LEFT JOIN LATERAL (
            SELECT COUNT(*) AS calls FROM tool_usage WHERE task_id=t.id
        ) tu ON true
        LEFT JOIN LATERAL (
            SELECT COUNT(*) AS misses FROM skill_usage WHERE task_id=t.id AND NOT found
        ) su ON true
        WHERE t.id=$1 AND t.deleted_at IS NULL
"""


async def outcome(task_id):
    row = await pool().fetchrow(SQL, task_id)
    if row is None:
        return None
    values = list(row.values())
    result = dict(zip(("task_id", "status", "category_id", "company_id"), values[:4]))
    result["findings"] = dict(
        zip(
            ("total", "confirmed", "open", "false_positive", "duplicate", "critical", "high", "medium", "low"),
            values[4:13],
        )
    )
    result["retests"] = dict(zip(("reproduced", "fixed", "inconclusive"), values[13:16]))
    result["tokens"] = dict(
        zip(("input_tokens", "output_tokens", "cache_read_tokens", "cache_write_tokens"), values[16:20])
    )
    result.update(zip(("tool_calls", "skill_misses", "wall_seconds"), values[20:]))
    return result


async def record_outcome(task_id, reason, duration_seconds, *, finding_count=0, goals_met=0, goals_total=0, run_token=None):
    status = {"timeout": "timeout", "error": "failed", "cancelled": "paused"}.get(reason, "done")
    # Empty planner output is an idle condition while goals remain unproved.
    if reason == "no_work" and goals_met < goals_total:
        return False
    changed = await pool().fetchval(
        """UPDATE tasks SET status=$1,terminal_reason=$2,duration_seconds=$3,
        finding_count=$4,goals_met=$5,goals_total=$6,completed_at=now(),queued=false,queued_at=NULL,updated_at=now()
        WHERE id=$7 AND ($8::text IS NULL OR run_token=$8) AND deleted_at IS NULL AND deleting_at IS NULL
        AND archived_at IS NULL AND NOT paused RETURNING id""",
        status,
        reason,
        duration_seconds,
        finding_count,
        goals_met,
        goals_total,
        task_id,
        run_token,
    )
    if changed and status in ("done", "timeout", "failed"):
        from deadfall.db.lessons import extract

        await extract(task_id)
    return bool(changed)
