from __future__ import annotations

import asyncio
import json

from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.responses import Response, StreamingResponse

from deadfall.db.connection import pool
from deadfall.db.records import decoded, get, insert, update
from deadfall.db.settings import get_setting, set_setting
from deadfall.server.auth import require_auth

router = APIRouter(prefix="/api/exploration", tags=["exploration"], dependencies=[Depends(require_auth)])


async def resolve_task(task="", *, optional=False):
    ident = task or await get_setting("active_task")
    if ident:
        row = await get("tasks", int(ident))
    else:
        row = decoded(
            await pool().fetchrow(
                "SELECT * FROM tasks WHERE deleted_at IS NULL AND archived_at IS NULL ORDER BY id DESC LIMIT 1"
            )
        )
    if not row and not optional:
        raise HTTPException(404, "task not found")
    return row


def node_dto(row):
    node = decoded(row)
    return {
        **node,
        "id": str(node["id"]),
        "type": node["kind"],
        "ts": node["created_at"].isoformat(),
        "payload": json.dumps(node["payload"]),
        "summary": node["payload"].get("text", node["payload"].get("summary", "")),
    }


def activity_dto(row):
    return {**decoded(row), "seq": row["id"], "ts": row["created_at"].isoformat()}


@router.get("/frontier")
async def frontier(task: str = ""):
    t = await resolve_task(task)
    rows = await pool().fetch(
        "SELECT * FROM exploration_nodes WHERE exploration_id=$1 AND kind='intent' AND state IN ('open','running','paused') ORDER BY priority DESC,id",
        t["exploration_id"],
    )
    return [node_dto(r) for r in rows]


@router.get("/intents")
async def intents(task: str = "", state: str = "", page: str = "", before: int = 0, limit: int = 300):
    t = await resolve_task(task)
    rows = await pool().fetch(
        "SELECT * FROM exploration_nodes WHERE exploration_id=$1 AND kind='intent' AND ($2='' OR state=$2) AND ($3::bigint=0 OR id<$3) ORDER BY id DESC LIMIT $4",
        t["exploration_id"],
        state,
        before,
        min(1000, max(1, limit)) + 1,
    )
    items = [node_dto(r) for r in rows[:limit]]
    return {"items": items, "has_more": len(rows) > limit} if page else items


@router.get("/graph")
async def graph(task: str = ""):
    from deadfall.db.exploration_sources import direct_sources

    t = await resolve_task(task)
    rows = await pool().fetch(
        "SELECT * FROM exploration_nodes WHERE exploration_id=$1 ORDER BY id", t["exploration_id"]
    )
    edges = await pool().fetch(
        "SELECT * FROM exploration_edges WHERE exploration_id=$1 ORDER BY src_id,dst_id,rel", t["exploration_id"]
    )
    result = {
        "nodes": [node_dto(r) for r in rows],
        "edges": [{"src": str(r["src_id"]), "dst": str(r["dst_id"]), "rel": r["rel"]} for r in edges],
    }
    for source in await direct_sources(t["exploration_id"]):
        inherited = await pool().fetch(
            "SELECT * FROM exploration_nodes WHERE exploration_id=$1 "
            "AND (kind<>'intent' OR state IN ('done','blocked','exhausted','stopped')) ORDER BY id",
            source["exploration_id"],
        )
        visible = {row["id"] for row in inherited}
        source_edges = await pool().fetch(
            "SELECT * FROM exploration_edges WHERE exploration_id=$1 ORDER BY src_id,dst_id,rel",
            source["exploration_id"],
        )
        result["nodes"].extend(
            {**node_dto(row), "inherited": True, "source_task_id": str(source["task_id"])}
            for row in inherited
        )
        result["edges"].extend(
            {"src": str(row["src_id"]), "dst": str(row["dst_id"]), "rel": row["rel"],
             "inherited": True, "source_task_id": str(source["task_id"])}
            for row in source_edges if row["src_id"] in visible and row["dst_id"] in visible
        )
    return result


@router.get("/nodes")
async def nodes(
    task: str = "",
    ids: str = "",
    kind: str = "",
    state: str = "",
    q: str = "",
    page: int = 1,
    size: int = 100,
    limit: int | None = None,
    order: str = "desc",
):
    t = await resolve_task(task)
    requested = [int(i) for i in ids.split(",") if i]
    size = min(2000, max(1, limit or size))
    page = max(1, page)
    where = "exploration_id=$1 AND ($2='' OR kind=ANY(string_to_array($2,','))) AND (cardinality($3::bigint[])=0 OR id=ANY($3)) AND ($4='' OR state=ANY(string_to_array($4,','))) AND ($5='' OR payload::text ILIKE '%'||$5||'%')"
    args = (t["exploration_id"], kind, requested, state, q)
    total = await pool().fetchval(f"SELECT count(*) FROM exploration_nodes WHERE {where}", *args)
    direction = "ASC" if order == "asc" else "DESC"
    rows = await pool().fetch(
        f"SELECT * FROM exploration_nodes WHERE {where} ORDER BY id {direction} LIMIT $6 OFFSET $7",
        *args,
        size,
        (page - 1) * size,
    )
    row_ids = [r["id"] for r in rows]
    edges = await pool().fetch(
        "SELECT * FROM exploration_edges WHERE exploration_id=$1 AND (src_id=ANY($2::bigint[]) OR dst_id=ANY($2))",
        t["exploration_id"],
        row_ids,
    )
    related = list({i for edge in edges for i in (edge["src_id"], edge["dst_id"])})
    refs = await pool().fetch("SELECT * FROM exploration_nodes WHERE id=ANY($1::bigint[])", related)
    anchors = await pool().fetch(
        "SELECT x.node_id,a.id,a.type,coalesce(a.url,a.domain,a.ip,a.app_name,'') AS label FROM exploration_anchors x JOIN assets a ON a.id=x.asset_id WHERE x.node_id=ANY($1::bigint[])",
        list(set(row_ids + related)),
    )
    assets = {}
    for anchor in anchors:
        assets.setdefault(str(anchor["node_id"]), []).append(
            {"id": anchor["id"], "type": anchor["type"], "label": anchor["label"]}
        )
    return {
        "items": [node_dto(r) for r in rows],
        "total": total,
        "page": page,
        "size": size,
        "edges": [{"src": str(e["src_id"]), "dst": str(e["dst_id"]), "rel": e["rel"]} for e in edges],
        "refs": {str(r["id"]): node_dto(r) for r in refs},
        "assets": assets,
    }


@router.get("/activity")
async def activity(
    task: str = "", since: int = 0, before: int = 0, worker: str = "", node: int = 0, limit: int = 100, intent: int = 0
):
    t = await resolve_task(task, optional=True)
    if not t:
        return {"items": [], "cursor": 0, "hasMore": False}
    limit = min(1000, max(1, limit))
    rows = await pool().fetch(
        "SELECT * FROM activity WHERE exploration_id=$1 AND id>$2 AND ($3::bigint=0 OR id<$3) AND ($4='' OR worker=$4) AND ($5::bigint=0 OR node_id=$5) ORDER BY id LIMIT $6",
        t["exploration_id"],
        since,
        before,
        worker,
        intent or node,
        limit + 1,
    )
    has_more = len(rows) > limit
    rows = rows[:limit]
    return {"items": [activity_dto(r) for r in rows], "cursor": rows[-1]["id"] if rows else since, "hasMore": has_more}


@router.get("/activity/history")
async def activity_history(task: str = "", session: str = "main", before: int = 0, limit: int = 200):
    t = await resolve_task(task)
    limit = min(1000, max(1, limit))
    node_id = 0
    seg = None
    if session.startswith("intent:"):
        node_id = int(session.split(":", 1)[1])
        worker = ""
    elif session == "plan":
        worker = "planner"
    elif session == "main" or session.startswith("main:"):
        worker = "mainagent"
        if ":" in session:
            seg = int(session.split(":")[1])
    else:
        raise HTTPException(400, "invalid session")
    async with pool().acquire() as conn, conn.transaction(isolation="repeatable_read", readonly=True):
        snapshot = await conn.fetchval(
            "SELECT coalesce(max(id),0) FROM activity WHERE exploration_id=$1", t["exploration_id"]
        )
        rows = await conn.fetch(
            """SELECT * FROM activity WHERE exploration_id=$1 AND id<=$2
            AND ($3::bigint=0 OR id<$3) AND ($4='' OR worker=$4)
            AND ($5::bigint=0 OR node_id=$5) AND ($6::int IS NULL OR coalesce(main_seg,0)=$6)
            ORDER BY id DESC LIMIT $7""",
            t["exploration_id"],
            snapshot,
            before,
            worker,
            node_id,
            seg,
            limit + 1,
        )
    has_more = len(rows) > limit
    rows = list(reversed(rows[:limit]))
    return {
        "items": [activity_dto(r) for r in rows],
        "snapshot_cursor": snapshot,
        "earliest_cursor": rows[0]["id"] if rows else 0,
        "has_more": has_more,
    }


@router.get("/activity/stream")
async def stream_activity(request: Request, task: str = "", since: int = 0):
    t = await resolve_task(task)

    async def generate():
        cursor = since
        while not await request.is_disconnected():
            rows = await pool().fetch(
                "SELECT * FROM activity WHERE exploration_id=$1 AND id>$2 ORDER BY id LIMIT 200",
                t["exploration_id"],
                cursor,
            )
            for row in rows:
                cursor = row["id"]
                yield "data: " + json.dumps(activity_dto(row), default=str) + "\n\n"
            if not rows:
                yield ": keepalive\n\n"
            await asyncio.sleep(1)

    return StreamingResponse(generate(), media_type="text/event-stream")


@router.get("/activity/{seq}")
async def activity_detail(seq: int, task: str = ""):
    from deadfall.db.exploration_sources import direct_sources
    t = await resolve_task(task)
    row = await pool().fetchrow("SELECT * FROM activity WHERE id=$1 AND exploration_id=$2", seq, t["exploration_id"])
    if row:
        return {"detail": row["detail"], **activity_dto(row)}
    sources = {s["exploration_id"]: s["task_id"] for s in await direct_sources(t["exploration_id"])}
    row = await pool().fetchrow("SELECT * FROM activity WHERE id=$1", seq)
    if row and row["exploration_id"] in sources:
        node = await pool().fetchrow("SELECT kind,state FROM exploration_nodes WHERE id=$1", row["node_id"]) if row["node_id"] else None
        terminal = node and node["kind"] == "intent" and node["state"] in ("done", "blocked", "exhausted", "stopped")
        result = activity_dto(row)
        result.update(inherited=True, source_task_id=str(sources[row["exploration_id"]]),
                      detail=row["detail"] if terminal else "")
        return result
    if not row:
        raise HTTPException(404, "activity not found")
    raise HTTPException(404, "activity not found")


@router.get("/main-sessions")
async def main_sessions(task: str = ""):
    t = await resolve_task(task)
    rows = await pool().fetch(
        "SELECT coalesce(main_seg,0) AS segment,min(created_at) AS started_at,max(created_at) AS last_at,count(*) AS count FROM activity WHERE exploration_id=$1 AND worker='mainagent' GROUP BY coalesce(main_seg,0) ORDER BY segment DESC",
        t["exploration_id"],
    )
    current = int(await get_setting(f"main.segment.{t['id']}", 0))
    sessions = [{"seq": r["segment"], "created_at": r["started_at"]} for r in rows]
    if not any(s["seq"] == 0 for s in sessions):
        sessions.append({"seq": 0, "created_at": t["created_at"]})
    return {"sessions": sessions, "current": current}


@router.post("/main-session/new")
async def new_session(body: dict | None = None, task: str = ""):
    body = body or {}
    t = await resolve_task(task or str(body.get("task") or body.get("task_id") or ""))
    key = f"main.segment.{t['id']}"
    segment = int(await get_setting(key) or 0) + 1
    await set_setting(key, segment)
    row = await insert(
        "activity",
        {
            "exploration_id": t["exploration_id"],
            "worker": "mainagent",
            "kind": "session_reset",
            "main_seg": segment,
            "summary": "New main session",
        },
    )
    return {"seq": segment, "current": segment, "created_at": row["created_at"], "segment": segment}


@router.get("/tokens")
async def tokens(task: str = ""):
    t = await resolve_task(task, optional=True)
    if not t:
        return {
            "workers": [], "sessions": [],
            "total": dict.fromkeys(("input_tokens", "output_tokens", "cache_read_tokens", "cache_write_tokens"), 0),
        }
    rows = await pool().fetch(
        "SELECT worker,coalesce(sum(input_tokens),0) AS input_tokens,coalesce(sum(output_tokens),0) AS output_tokens,coalesce(sum(cache_read),0) AS cache_read_tokens,coalesce(sum(cache_write),0) AS cache_write_tokens FROM llm_usage WHERE exploration_id=$1 GROUP BY worker",
        t["exploration_id"],
    )
    sessions = await pool().fetch(
        """SELECT CASE WHEN node_id IS NOT NULL THEN 'intent:'||node_id::text
        WHEN worker='planner' THEN 'plan' ELSE 'main:'||coalesce(main_seg,0)::text END AS session,
        sum(input_tokens) AS input_tokens,sum(output_tokens) AS output_tokens,
        sum(cache_read_tokens) AS cache_read_tokens,sum(cache_write_tokens) AS cache_write_tokens
        FROM activity WHERE exploration_id=$1 AND kind='result' GROUP BY 1 ORDER BY 1""",
        t["exploration_id"],
    )
    return {
        "workers": [dict(r) for r in rows],
        "sessions": [dict(r) for r in sessions],
        "total": {
            k: sum(r[k] for r in rows)
            for k in ("input_tokens", "output_tokens", "cache_read_tokens", "cache_write_tokens")
        },
    }


from deadfall.server.finding_views import (
    rows as finding_rows,
    dto as finding_dto,
    filters as finding_filters,
    page as finding_page,
)


@router.get("/findings")
async def findings(request: Request):
    page, size = finding_page(request)
    rows, total = await finding_rows(**finding_filters(request), limit=size, offset=(page - 1) * size)
    items = [await finding_dto(row) for row in rows]
    if "page" not in request.query_params and "limit" not in request.query_params:
        return items
    return {"items": items, "total": total, "page": page, "page_size": size}


@router.get("/findings/groups")
async def groups(request: Request):
    from deadfall.server.finding_views import grouped

    page, size = finding_page(request)
    items, total, finding_total = await grouped(finding_filters(request), page, size)
    return {"items": items, "total": total, "finding_total": finding_total, "page": page, "page_size": size}


@router.get("/findings/asset-tree")
async def asset_tree(request: Request):
    from deadfall.server.finding_views import tree

    filters = finding_filters(request)
    filters.pop("asset_scope")
    rows, _ = await finding_rows(**filters, limit=None)
    return await tree(rows)


@router.get("/findings/stats")
async def finding_stats(request: Request):
    import time
    from deadfall.server.archive_statistics import BACKFILL_SECONDS, supplement

    rows = await pool().fetch("SELECT severity,status,verification_status,vulnclass,count(*) AS count FROM findings GROUP BY 1,2,3,4")
    tasks = await pool().fetch(
        "SELECT f.task_id AS id,coalesce(t.name,'') AS name,coalesce(t.description,'') AS description,count(*) AS count FROM findings f LEFT JOIN tasks t ON t.id=f.task_id GROUP BY 1,2,3"
    )
    result = {
        "total": sum(r["count"] for r in rows),
        "pending": sum(r["count"] for r in rows if r["status"] == "pending"),
        **{s: sum(r["count"] for r in rows if r["severity"] == s) for s in ("critical", "high", "medium", "low")},
        "vulnclasses": sorted({r["vulnclass"] for r in rows if r["vulnclass"]}),
        "tasks": [dict(r) for r in tasks],
        "verification": {s: sum(r["count"] for r in rows if r["verification_status"] == s)
                         for s in {r["verification_status"] for r in rows}},
    }
    cold = await pool().fetch("SELECT a.* FROM task_archives a JOIN tasks t ON t.id=a.task_id WHERE t.archived_at IS NOT NULL")
    classes = set(result["vulnclasses"])
    deadline = time.monotonic() + BACKFILL_SECONDS
    warnings = []
    for raw in cold:
        row = decoded(raw)
        aggregate, warning = await supplement(row, request.app.state.data_dir, deadline)
        if warning:
            warnings.append(warning)
        severity = aggregate.get("findings") or {}
        count = sum(severity.values())
        result["total"] += count
        result["pending"] += (aggregate.get("finding_statuses") or {}).get("pending", 0)
        for key in ("critical", "high", "medium", "low"):
            result[key] += severity.get(key, 0)
        classes.update(aggregate.get("finding_vulnclasses") or [])
        for key, value in (aggregate.get("finding_verifications") or {}).items():
            result["verification"][key] = result["verification"].get(key, 0) + value
        if count:
            result["tasks"].append({"id": row["task_id"], "name": row["task_name"],
                                    "description": row["task_description"], "count": count})
    result["vulnclasses"] = sorted(classes)
    result["tasks"].sort(key=lambda r: (-r["count"], r["id"] or 0))
    if warnings:
        result["warnings"] = warnings
    return result


@router.get("/findings/export")
async def export_findings(
    request: Request,
    format: str = "json",
    scope: str = "filtered",
    ids: str = "",
    include_dismissed: bool = False,
):
    import csv
    import io
    from deadfall.report.findings import prepare, markdown, evidence_zip, severity_sort_key
    from deadfall.server.finding_views import integer

    if scope not in ("filtered", "all", "selected"):
        raise HTTPException(400, "unsupported export scope")
    if format not in ("json", "csv", "md", "markdown", "md-single", "md-zip"):
        raise HTTPException(400, "unsupported export format")
    filters = finding_filters(request) if scope == "filtered" else {}
    if scope == "selected":
        selected = list(dict.fromkeys(integer(i) for i in ids.split(",")))
        if not selected or 0 in selected:
            raise HTTPException(400, "selected export requires valid finding IDs")
        filters["ids"] = selected
    explicit_status = scope == "filtered" and filters.get("status") not in (None, "", "all")
    if not include_dismissed and not explicit_status and scope != "selected":
        filters["exclude_statuses"] = DISMISSED_FINDING_STATUSES

    rows = []
    offset = 0
    while len(rows) < MAX_EXPORT_FINDINGS:
        batch_limit = min(EXPORT_BATCH_SIZE, MAX_EXPORT_FINDINGS - len(rows))
        batch, total = await finding_rows(**filters, limit=batch_limit, offset=offset)
        if not batch:
            break
        rows.extend(batch)
        offset += len(batch)
        if len(batch) < batch_limit or offset >= total:
            break
    rows.sort(key=severity_sort_key)

    try:
        found, bodies = await prepare(rows, request.app.state.data_dir, with_bodies=format == "md-zip")
        if format == "json":
            content, media, suffix = json.dumps(found, default=str), "application/json", "json"
        elif format in ("md", "markdown", "md-single"):
            content, media, suffix = "\n\n".join(markdown(f) for f in found), "text/markdown", "md"
        elif format == "md-zip":
            content, media, suffix = evidence_zip(found, bodies), "application/zip", "zip"
        else:
            out = io.StringIO()
            fields = ["id", "name", "vulnclass", "severity", "status", "report_state", "task_id", "task_name",
                      "task_description", "created_at", "verification_status", "poe_level", "verification_note",
                      "summary", "evidence", "counterevidence", "confidence_rationale", "report", "evidence_version",
                      "report_evidence_version", "report_stale", "assets", "traffic_count"]
            writer = csv.DictWriter(out, fields, extrasaction="ignore")
            writer.writeheader()
            writer.writerows({**f, "assets": json.dumps(f.get("assets", []), default=str)} for f in found)
            content, media, suffix = out.getvalue(), "text/csv", "csv"
    except (ValueError, OSError) as exc:
        raise HTTPException(409, str(exc)) from exc
    return Response(content, media_type=media, headers={"Content-Disposition": f'attachment; filename="findings.{suffix}"'})


FINDING_STATUSES = {
    "pending",
    "in_progress",
    "confirmed",
    "resolved",
    "fixed",
    "false_positive",
    "ignored",
    "duplicate",
    "risk_accepted",
}
REPORT_STATES = {"none", "submitted", "accepted", "rejected", "duplicate"}
FINDING_SEVERITIES = {"critical", "high", "medium", "low", "info"}
DISMISSED_FINDING_STATUSES = ("false_positive", "duplicate", "ignored")
EXPORT_BATCH_SIZE = 500
MAX_EXPORT_FINDINGS = 10_000


def _parse_bulk_ids(raw_ids) -> list[int]:
    if not isinstance(raw_ids, list) or len(raw_ids) > 5000:
        raise HTTPException(400, "ids must be a list of 1 to 500 positive integers")
    parsed = []
    for item in raw_ids:
        if isinstance(item, bool):
            raise HTTPException(400, "ids must contain positive integers")
        if isinstance(item, int):
            value = item
        elif isinstance(item, str) and item.strip().isdecimal():
            value = int(item.strip())
        else:
            raise HTTPException(400, "ids must contain positive integers")
        if not 1 <= value <= 9223372036854775807:
            raise HTTPException(400, "ids must contain positive integers")
        parsed.append(value)
    ids = list(dict.fromkeys(parsed))
    if not 1 <= len(ids) <= 500:
        raise HTTPException(400, "ids must contain 1 to 500 unique finding IDs")
    return ids


async def _reopen_goals_for_invalidated_finding(conn, node_id: int) -> None:
    """Reopen goals proved exclusively by an invalidated finding node (#447)."""
    await conn.execute(
        """UPDATE exploration_nodes g
           SET state='open', updated_at=now()
           WHERE g.kind='goal' AND g.state='met'
           AND EXISTS(
               SELECT 1 FROM exploration_edges e
               WHERE e.src_id=$1 AND e.dst_id=g.id AND e.rel='proves'
           )
           AND NOT EXISTS(
               SELECT 1 FROM exploration_edges e
               JOIN exploration_nodes ev ON ev.id=e.src_id
               LEFT JOIN findings f ON f.node_id=ev.id
               WHERE e.dst_id=g.id AND e.rel='proves' AND e.src_id<>$1
               AND (ev.kind<>'finding' OR COALESCE(f.status,'pending') NOT IN ('false_positive','duplicate','ignored'))
           )""",
        node_id,
    )


@router.post("/findings/bulk")
async def bulk_findings(body: dict):
    allowed = {"ids", "status", "report_state", "severity"}
    if set(body) - allowed:
        raise HTTPException(400, "unsupported bulk finding fields")
    ids = _parse_bulk_ids(body.get("ids"))
    updates = {}
    if "status" in body and body["status"] is not None:
        if body["status"] not in FINDING_STATUSES:
            raise HTTPException(400, "invalid status")
        updates["status"] = body["status"]
    if "report_state" in body and body["report_state"] is not None:
        if body["report_state"] not in REPORT_STATES:
            raise HTTPException(400, "invalid report_state")
        updates["report_state"] = body["report_state"]
    if "severity" in body and body["severity"] is not None:
        if body["severity"] not in FINDING_SEVERITIES:
            raise HTTPException(400, "invalid severity")
        updates["severity"] = body["severity"]
    if not updates:
        raise HTTPException(400, "at least one of status, report_state, or severity is required")

    async with pool().acquire() as conn, conn.transaction():
        rows = await conn.fetch(
            "SELECT * FROM findings WHERE id = ANY($1::bigint[]) ORDER BY id FOR UPDATE",
            ids,
        )
        if not rows:
            return {"updated": 0, "ids": [], "missing": ids}
        found_ids = [r["id"] for r in rows]
        found_set = set(found_ids)
        missing_ids = [i for i in ids if i not in found_set]

        args: list = [found_ids]
        sets = []
        for col in ("status", "report_state", "severity"):
            if col in updates:
                args.append(updates[col])
                sets.append(f"{col}=${len(args)}")
        await conn.execute(
            f"UPDATE findings SET {','.join(sets)} WHERE id = ANY($1::bigint[])",
            *args,
        )

        node_ids = [r["node_id"] for r in rows if r["node_id"]]
        if node_ids:
            await conn.execute(
                "UPDATE exploration_nodes SET payload=payload||$2::jsonb WHERE id=ANY($1::bigint[])",
                node_ids,
                json.dumps(updates),
            )

        if "status" in updates:
            from deadfall.db.lessons import extract as extract_lessons

            new_status = str(updates["status"]).strip().lower()
            affected_tasks = set()
            for r in rows:
                old_status = str(r["status"] or "").strip().lower()
                if old_status != new_status:
                    if new_status in DISMISSED_FINDING_STATUSES and r["node_id"]:
                        await _reopen_goals_for_invalidated_finding(conn, r["node_id"])
                    if r["task_id"] and (new_status in DISMISSED_FINDING_STATUSES or old_status in DISMISSED_FINDING_STATUSES):
                        affected_tasks.add(r["task_id"])
            for tid in sorted(affected_tasks):
                await extract_lessons(tid, connection=conn)

        return {"updated": len(found_ids), "ids": found_ids, "missing": missing_ids}


@router.get("/findings/retests/active")
async def active_retests():
    from deadfall.server.retest_admission import projection

    return {
        "retests": [
            projection(r, active=True)
            for r in await pool().fetch(
                "SELECT * FROM finding_retests WHERE status IN ('pending','running') ORDER BY id"
            )
        ]
    }


async def finding(ident: int):
    row = await get("findings", ident)
    if not row:
        raise HTTPException(404, "finding not found")
    return row


@router.get("/findings/{ident}")
async def finding_detail(ident: int):
    return await finding_dto(await finding(ident), True)


@router.patch("/findings/{ident}")
async def patch_finding(ident: int, body: dict):
    row = await finding(ident)
    allowed = {
        "name",
        "summary",
        "evidence",
        "severity",
        "status",
        "report_state",
        "report",
        "vulnclass",
        "asset_ids",
        "counterevidence",
        "confidence_rationale",
    }
    if set(body) - allowed:
        raise HTTPException(400, "unsupported finding fields")
    if "severity" in body and body["severity"] not in (*FINDING_SEVERITIES, ""):
        raise HTTPException(400, "invalid severity")
    if "status" in body and body["status"] not in FINDING_STATUSES:
        raise HTTPException(400, "invalid status")
    if "report_state" in body and body["report_state"] not in REPORT_STATES:
        raise HTTPException(400, "invalid report_state")
    async with pool().acquire() as conn, conn.transaction():
        from deadfall.server.routes_finding_traffic import locked

        row = decoded(await locked(conn, ident))
        if "asset_ids" in body:
            body["asset_ids"] = list(dict.fromkeys(int(i) for i in body["asset_ids"]))
            if len(body["asset_ids"]) != await conn.fetchval(
                "SELECT count(*) FROM assets WHERE id=ANY($1::bigint[])", body["asset_ids"]
            ):
                raise HTTPException(400, "asset not found")
        if "evidence" in body and body["evidence"] != row["evidence"]:
            body["evidence_version"] = row["evidence_version"] + 1
        if "report" in body:
            body["report_evidence_version"] = body.get("evidence_version", row["evidence_version"])
            body.update(verification_status="unverified", verification_note="report edited; verification must be repeated", poe_level=0)
        updated = await update("findings", ident, body, connection=conn)
        if row["node_id"]:
            await conn.execute(
                "UPDATE exploration_nodes SET payload=payload||$2::jsonb WHERE id=$1", row["node_id"], json.dumps(body)
            )
            if "asset_ids" in body:
                await conn.execute("DELETE FROM exploration_anchors WHERE node_id=$1", row["node_id"])
                for asset_id in body["asset_ids"]:
                    await conn.execute(
                        "INSERT INTO exploration_anchors(node_id,asset_id) VALUES($1,$2)", row["node_id"], asset_id
                    )
        if body.get("status", row["status"]) != row["status"]:
            new_status = str(body.get("status", "")).strip().lower()
            if row["node_id"] and new_status in DISMISSED_FINDING_STATUSES:
                await _reopen_goals_for_invalidated_finding(conn, row["node_id"])
            if row["task_id"]:
                from deadfall.db.lessons import extract as extract_lessons

                await extract_lessons(row["task_id"], connection=conn)
            await insert(
                "notification_events",
                {
                    "kind": "finding_status_changed",
                    "finding_id": ident,
                    "snapshot": {**updated, "previous_status": row["status"]},
                },
                connection=conn,
            )
    return await finding_dto(updated, True)


@router.delete("/findings/{ident}")
async def delete_finding(ident: int):
    async with pool().acquire() as conn, conn.transaction():
        from deadfall.server.routes_finding_traffic import locked

        row = await locked(conn, ident)
        await conn.execute("DELETE FROM findings WHERE id=$1", ident)
        if row["node_id"]:
            await conn.execute("DELETE FROM exploration_nodes WHERE id=$1", row["node_id"])
    return {"deleted": ident}


@router.get("/findings/{ident}/lineage")
async def lineage(ident: int):
    row = await finding(ident)
    if not row["node_id"]:
        return {"nodes": [], "edges": []}
    nodes = await pool().fetch(
        "WITH RECURSIVE ancestors(id) AS (SELECT $1::bigint UNION SELECT e.src_id FROM exploration_edges e JOIN ancestors a ON e.dst_id=a.id) SELECT n.* FROM exploration_nodes n JOIN ancestors a ON a.id=n.id ORDER BY n.id",
        row["node_id"],
    )
    ids = [n["id"] for n in nodes]
    edges = await pool().fetch(
        "SELECT * FROM exploration_edges WHERE src_id=ANY($1::bigint[]) AND dst_id=ANY($1::bigint[])", ids
    )
    return {"nodes": [node_dto(n) for n in nodes], "edges": [dict(e) for e in edges]}


@router.post("/findings/{ident}/deepen")
async def deepen(ident: int, body: dict):
    row = await finding(ident)
    if not row["task_id"]:
        raise HTTPException(400, "finding has no task")
    text = body.get("description", body.get("message", body.get("instruction", "")))
    if not isinstance(text, str) or len(text.strip()) > 4000:
        raise HTTPException(400, "description must be text of at most 4000 characters")
    text = text.strip() or f"Investigate the impact of finding {ident}: {row['name']}"
    async def mutation(conn, task):
        from deadfall.db.lifecycle import lock_finding
        current = decoded(await lock_finding(conn, ident))
        if current["task_id"] != task["id"]:
            raise ValueError("finding task changed")
        intent = await insert(
            "exploration_nodes",
            {
                "exploration_id": task["exploration_id"],
                "kind": "intent",
                "state": "open",
                "origin": "human",
                "payload": {
                    "text": text, "description": text,
                    "finding_id": ident,
                },
                "priority": 10,
            },
            connection=conn,
        )
        if current["node_id"]:
            await conn.execute(
                "INSERT INTO exploration_edges(exploration_id,src_id,dst_id,rel) VALUES($1,$2,$3,'spawns')",
                task["exploration_id"],
                current["node_id"],
                intent["id"],
            )
        for asset_id in current["asset_ids"]:
            await conn.execute(
                "INSERT INTO exploration_anchors(node_id,asset_id) SELECT $1,id FROM assets WHERE id=$2 ON CONFLICT DO NOTHING",
                intent["id"],
                int(asset_id),
            )
        audit = await insert("activity", {"exploration_id": task["exploration_id"], "node_id": intent["id"],
                            "worker": "main", "kind": "user", "detail": text}, connection=conn)
        from deadfall.notify.events import emit_exploration_broadcast

        await emit_exploration_broadcast(
            conn,
            exploration_id=task["exploration_id"],
            node_id=intent["id"],
            node_kind="intent",
            state="open",
            payload={"text": text, "description": text, "finding_id": ident},
            origin="human",
            task_id=task["id"],
            task_name=task.get("name", ""),
            asset_ids=[int(a) for a in current["asset_ids"]],
        )
        return {"intent_id": str(intent["id"]), "audit": audit}
    from deadfall.server.engine import get_engine
    try:
        admitted = await get_engine().start_task(row["task_id"], mutation=mutation)
    except (RuntimeError, ValueError) as exc:
        raise HTTPException(409, str(exc)) from exc
    from deadfall.server.broadcast import manager, BroadcastEvent
    await manager.broadcast(BroadcastEvent(kind="activity", payload={**admitted["mutation"]["audit"], "task_id": str(row["task_id"])}))
    return {"intent_id": admitted["mutation"]["intent_id"], "task_id": str(row["task_id"]),
            "state": "open", "queued": admitted["queued"], "status": admitted["status"]}


@router.get("/findings/{ident}/retests")
async def retests(ident: int):
    from deadfall.server.retest_admission import projection

    await finding(ident)
    return {
        "retests": [
            projection(r)
            for r in await pool().fetch("SELECT * FROM finding_retests WHERE finding_id=$1 ORDER BY id DESC", ident)
        ]
    }


@router.post("/findings/{ident}/retests")
async def start_retest(ident: int, body: dict, response: Response):
    from deadfall.server.retest_admission import start

    data, response.status_code = await start(ident, body)
    return data
