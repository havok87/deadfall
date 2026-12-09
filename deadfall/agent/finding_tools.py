"""Finding workflows bound to the active conversation and task."""

import json
from deadfall.agent.tools import Tool
from deadfall.agent.run_context import current
from deadfall.db.connection import pool
from deadfall.db.records import decoded


async def bound_retest():
    ctx = current.get()
    if not ctx or not ctx.conversation_id:
        raise ValueError("no retest session")
    row = await pool().fetchrow("SELECT * FROM finding_retests WHERE conversation_id=$1", ctx.conversation_id)
    if not row:
        raise ValueError("no retest bound to this conversation")
    return decoded(row)


async def context(params):
    retest = await bound_retest()
    snapshot = retest.get("snapshot") or {}
    constraints = snapshot.get("constraints", [])
    return json.dumps({"retest": retest, "current_constraints": constraints}, default=str)


async def verdict(params):
    retest = await bound_retest()
    summary, evidence = params.get("summary"), params.get("evidence")
    if not isinstance(summary, str) or not isinstance(evidence, str):
        raise ValueError("summary and actual retest evidence are required")
    summary, evidence = summary.strip(), evidence.strip()
    if (
        params.get("verdict") not in ("reproduced", "fixed", "inconclusive")
        or not summary
        or not evidence
    ):
        raise ValueError("verdict, summary and actual retest evidence are required")
    if len(summary.encode()) > 16000 or len(evidence.encode()) > 128000:
        raise ValueError("retest conclusion exceeds summary 16KB or evidence 128KB")
    status = await pool().execute(
        "UPDATE finding_retests SET verdict=$2,summary=$3,evidence=$4 WHERE id=$1 AND status='running' "
        "AND (verdict='' OR (verdict=$2 AND summary=$3 AND evidence=$4))",
        retest["id"],
        params["verdict"],
        summary,
        evidence,
    )
    if status == "UPDATE 0":
        raise ValueError("this retest already has a conclusion or is no longer running")
    return json.dumps({"ok": True, "verdict": params["verdict"]})


async def report(params):
    from deadfall.server.finding_verification import save_report
    from deadfall.server.engine import get_engine

    ctx = current.get()
    ident = int(params["finding_id"])
    version = int(params["evidence_version"])
    async with pool().acquire() as conn, conn.transaction():
        row = await conn.fetchrow(
            "SELECT * FROM findings WHERE (id=$1 OR node_id=$1) AND ($2::bigint IS NULL OR task_id=$2) ORDER BY (id=$1) DESC LIMIT 1 FOR UPDATE",
            ident,
            ctx.task_id if ctx else None,
        )
        if not row:
            raise ValueError("finding not found")
        if row["evidence_version"] != version:
            raise ValueError("evidence changed; read the current evidence before reporting")
    return json.dumps({"ok": True, **await save_report(row["id"], params, get_engine().data_dir)})


def tools():
    from deadfall.server.finding_verification import SCHEMA

    return [
        Tool(
            "get_finding_retest_context",
            "Read the finding snapshot bound to this retest session.",
            {"type": "object", "properties": {}},
            context,
        ),
        Tool(
            "record_finding_retest_result",
            "Record one evidence-backed conclusion for this retest.",
            {
                "type": "object",
                "properties": {
                    "verdict": {"type": "string", "enum": ["reproduced", "fixed", "inconclusive"]},
                    "summary": {"type": "string"},
                    "evidence": {"type": "string"},
                },
                "required": ["verdict", "summary", "evidence"],
            },
            verdict,
        ),
        Tool(
            "update_finding_report",
            "Save a report for the evidence version actually read.",
            {
                "type": "object",
                "properties": {
                    "finding_id": {"type": "integer"},
                    "report": {"type": "string"},
                    "evidence_version": {"type": "integer"},
                    **SCHEMA,
                },
                "required": ["finding_id", "report", "evidence_version"],
            },
            report,
        ),
    ]


async def finish(conversation_id, status, error=""):
    async with pool().acquire() as conn, conn.transaction():
        row = await conn.fetchrow(
            "SELECT * FROM finding_retests WHERE conversation_id=$1 AND status='running' FOR UPDATE", conversation_id
        )
        if not row:
            return
        if status == "completed" and not row["verdict"]:
            status, error = "failed", "session finished without a retest conclusion"
        await conn.execute(
            "UPDATE finding_retests SET status=$2,error=$3,finished_at=now() WHERE id=$1", row["id"], status, error
        )
        if status == "completed" and row["verdict"] == "reproduced":
            await conn.execute(
                "UPDATE findings SET verification_status='verified',verification_note=$2 WHERE id=$1 "
                "AND verification_status IN ('unverified','not_assessed','blocked')",
                row["finding_id"], f"reproduced by retest #{row['id']}",
            )
        if status == "completed" and row["verdict"] == "fixed":
            finding = await conn.fetchrow(
                "UPDATE findings SET status='fixed',verification_status='verified',verification_note=$2 WHERE id=$1 RETURNING *",
                row["finding_id"], f"retest #{row['id']}: fixed — {row['summary'][:500]}",
            )
            from deadfall.db.records import insert

            if finding:
                await insert(
                    "notification_events",
                    {"kind": "finding_status_changed", "finding_id": finding["id"], "snapshot": decoded(finding)},
                    connection=conn,
                )
        if status == "completed":
            retest_task_id = await conn.fetchval("SELECT task_id FROM findings WHERE id=$1", row["finding_id"])
            if retest_task_id:
                from deadfall.db.lessons import extract as extract_lessons

                await extract_lessons(retest_task_id, connection=conn)
