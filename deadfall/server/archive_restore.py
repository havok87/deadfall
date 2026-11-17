"""Database restoration and reference repair for portable task manifests."""

from __future__ import annotations

from datetime import datetime, timezone
import json

from deadfall.db.records import columns
from deadfall.server.archive_codec import json_default


async def insert_row(conn, table, row, *, shared=False):
    schema = await columns(table)
    if table in ("llm_usage", "llm_records"):
        # Portable archives created before normalization must retain legacy
        # pricing, even though new writes now default to normalized_v1.
        row = {"usage_semantics": "legacy", **row}
    fields = {key: value for key, value in row.items() if key in schema}
    if not fields:
        return
    names = ",".join('"' + key + '"' for key in fields)
    await conn.execute(
        f"INSERT INTO {table} ({names}) SELECT {names} FROM jsonb_populate_record(NULL::{table},$1::jsonb)"
        + (" ON CONFLICT DO NOTHING" if shared else ""),
        json.dumps(fields, default=json_default),
    )


async def restore_stub(conn, table, row, overrides):
    schema = await columns(table)
    fields = {key: value for key, value in {**row, **overrides}.items() if key in schema and key != "id"}
    sets = ",".join(f'"{key}"=archived."{key}"' for key in fields)
    await conn.execute(
        f"UPDATE {table} current SET {sets} FROM jsonb_populate_record(NULL::{table},$2::jsonb) archived WHERE current.id=$1",
        row["id"], json.dumps(fields, default=json_default),
    )


async def natural_asset_id(conn, row):
    from deadfall.db.asset_normalize import url_keys

    kind = row["type"]
    if kind == "root_domain":
        where, args = "type='root_domain' AND domain=$1", [row.get("domain")]
    elif kind == "ip":
        where, args = "type='ip' AND ip=$1", [row.get("ip")]
    elif kind == "subdomain":
        where, args = "type='subdomain' AND domain=$1 AND coalesce(record_type,'')=$2", [row.get("domain"), row.get("record_type") or ""]
    elif kind == "app":
        if row.get("bundle_id"):
            where, args = "type='app' AND bundle_id=$1", [row["bundle_id"]]
        else:
            where, args = "type='app' AND bundle_id IS NULL AND app_name=$1", [row.get("app_name")]
    elif kind == "service" and row.get("service_type") == "http":
        where, args = "type='service' AND service_type='http' AND url=ANY($1::text[])", [url_keys(row["url"])]
    elif kind == "service":
        where = "type='service' AND service_type='other' AND coalesce(domain,'')=$1 AND coalesce(ip,'')=$2 AND port=$3 AND service_name=$4"
        args = [row.get("domain") or "", row.get("ip") or "", row.get("port"), row.get("service_name")]
    elif kind == "endpoint":
        where, args = "type='endpoint' AND url=ANY($1::text[]) AND method=$2", [url_keys(row["url"]), row.get("method")]
    else:
        raise ValueError(f"unsupported archived asset type: {kind}")
    return await conn.fetchval("SELECT id FROM assets WHERE " + where + " ORDER BY id LIMIT 1", *args)


async def restore_assets(conn, rows, task_id, warnings):
    mapping = {}
    for original in rows:
        row = dict(original)
        if row["type"] in ("endpoint", "service") and row.get("url"):
            from deadfall.db.asset_normalize import normalize_url

            row["url"] = normalize_url(row["url"])
        old_id = int(row["id"])
        if old_id <= 0:
            raise ValueError("invalid archived asset ID")
        if row.get("company_id") and not await conn.fetchval("SELECT id FROM companies WHERE id=$1", row["company_id"]):
            warnings.append(f"asset {old_id} company was deleted; restored as unaffiliated")
            row["company_id"], row["company_source"] = None, "explicit"
        current = await natural_asset_id(conn, row)
        if current is None:
            candidate = old_id
            while await conn.fetchval("SELECT id FROM assets WHERE id=$1", candidate):
                candidate = await conn.fetchval("SELECT nextval(pg_get_serial_sequence('assets','id'))")
            row["id"] = candidate
            row["task_ids"] = list(dict.fromkeys([*(row.get("task_ids") or []), task_id]))
            await insert_row(conn, "assets", row, shared=True)
            # Natural-key insert races are resolved by the winning row. Do not
            # abort the entire restore or assume our proposed numeric ID won.
            current = await natural_asset_id(conn, row)
            if current is None:
                row["id"] = await conn.fetchval("SELECT nextval(pg_get_serial_sequence('assets','id'))")
                await insert_row(conn, "assets", row, shared=True)
                current = await natural_asset_id(conn, row)
            if current is None:
                raise ValueError("archived asset identity could not be restored")
            await conn.execute(
                "UPDATE assets SET task_ids=ARRAY(SELECT DISTINCT unnest(task_ids||ARRAY[$2::bigint])) WHERE id=$1",
                current, task_id,
            )
            if current != old_id:
                warnings.append(f"asset {old_id} ID was occupied; restored as {current}")
        else:
            await conn.execute(
                "UPDATE assets SET task_ids=ARRAY(SELECT DISTINCT unnest(task_ids||ARRAY[$2::bigint])) WHERE id=$1",
                current, task_id,
            )
        mapping[old_id] = current
    return mapping


def remap_assets(tables, mapping):
    for table in ("exploration_anchors", "task_asset_links"):
        for row in tables.get(table, []):
            row["asset_id"] = mapping.get(row["asset_id"], row["asset_id"])
    for table in ("exploration_nodes", "findings"):
        for row in tables.get(table, []):
            container = row.get("payload") if table == "exploration_nodes" else row
            if isinstance(container, dict) and isinstance(container.get("asset_ids"), list):
                container["asset_ids"] = [mapping.get(int(value), value) for value in container["asset_ids"]]


async def sanitize_row(conn, table, original, warnings):
    row = dict(original)
    if table == "task_relations":
        if not await conn.fetchval("SELECT id FROM tasks WHERE id=$1 AND deleted_at IS NULL", row["source_task_id"]):
            warnings.append(f"source task {row['source_task_id']} is unavailable; inheritance skipped")
            return None
    if table == "task_llm_profiles":
        if not await conn.fetchval("SELECT id FROM llm_profiles WHERE id=$1", row["profile_id"]):
            warnings.append(f"LLM profile {row['profile_id']} was deleted; chain entry skipped")
            return None
    if table == "task_scope" and row.get("company_id"):
        if not await conn.fetchval("SELECT id FROM companies WHERE id=$1", row["company_id"]):
            warnings.append(f"company {row['company_id']} was deleted; associated scope skipped")
            return None
    if table == "intercept_pending":
        if not row.get("decision_source"):
            row["decision_source"] = "rule" if row.get("rule_id") else "unknown"
        if row.get("status") == "pending":
            row.update(status="timeout", reason="approval timed out while the task was archived", decided_at=datetime.now(timezone.utc))
            if isinstance(row.get("audit"), dict):
                row["audit"].update(effective_action="deny", decision_reason=row["reason"], execution_status="not_executed")
        elif isinstance(row.get("audit"), dict) and row["audit"].get("execution_status") == "awaiting_result":
            row["audit"]["execution_status"] = "unknown"
    if table == "side_question_sessions" and row.get("memory") is None:
        row["memory"] = {}
    if table == "side_question_requests" and row.get("context_info") is None:
        row["context_info"] = {}
    if table == "findings":
        row["evidence_version"] = row.get("evidence_version") or 0
        row["report_evidence_version"] = row.get("report_evidence_version") or 0
        from deadfall.server.finding_verification import STATUSES, validate

        row["verification_status"] = row.get("verification_status") or "unverified"
        row["verification_note"] = row.get("verification_note") or ""
        row["poe_level"] = row.get("poe_level") or 0
        if row["verification_status"] not in STATUSES:
            raise ValueError("invalid archived verification status")
        validate(row["poe_level"])
    return row


async def synchronize_sequence(conn, table):
    schema = await columns(table)
    if "id" not in schema or "nextval" not in (schema["id"]["column_default"] or ""):
        return
    await conn.execute(
        f"SELECT setval(pg_get_serial_sequence($1,'id'), greatest(coalesce((SELECT max(id) FROM {table}),1),nextval(pg_get_serial_sequence($1,'id'))),true)",
        table,
    )
