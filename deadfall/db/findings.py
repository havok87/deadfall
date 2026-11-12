"""Schema-aligned record operations; identifiers and JSON are handled centrally."""

from deadfall.db.records import get, select, insert, update, delete


async def get_finding(ident):
    return await get("findings", ident, key_column="id")


async def list_findings(*, limit=50, offset=0, **filters):
    return await select("findings", filters=filters, limit=limit, offset=offset)


async def create_finding(**fields):
    return await insert("findings", fields)


async def update_finding(ident, **fields):
    return await update("findings", ident, fields, key_column="id")


async def delete_finding(ident):
    return await delete("findings", ident, key_column="id")


async def get_finding_retest(ident):
    return await get("finding_retests", ident, key_column="id")


async def list_finding_retests(*, limit=50, offset=0, **filters):
    return await select("finding_retests", filters=filters, limit=limit, offset=offset)


async def create_finding_retest(**fields):
    return await insert("finding_retests", fields)


async def update_finding_retest(ident, **fields):
    return await update("finding_retests", ident, fields, key_column="id")


async def delete_finding_retest(ident):
    return await delete("finding_retests", ident, key_column="id")


async def get_finding_traffic_binding(ident):
    return await get("finding_traffic_bindings", ident, key_column="id")


async def list_finding_traffic_bindings(*, limit=50, offset=0, **filters):
    return await select("finding_traffic_bindings", filters=filters, limit=limit, offset=offset)


async def create_finding_traffic_binding(**fields):
    return await insert("finding_traffic_bindings", fields)


async def update_finding_traffic_binding(ident, **fields):
    return await update("finding_traffic_bindings", ident, fields, key_column="id")


async def delete_finding_traffic_binding(ident):
    return await delete("finding_traffic_bindings", ident, key_column="id")


async def get_traffic_evidence_snapshot(ident):
    return await get("traffic_evidence_snapshots", ident, key_column="id")


async def list_traffic_evidence_snapshots(*, limit=50, offset=0, **filters):
    return await select("traffic_evidence_snapshots", filters=filters, limit=limit, offset=offset)


async def create_traffic_evidence_snapshot(**fields):
    return await insert("traffic_evidence_snapshots", fields)


async def update_traffic_evidence_snapshot(ident, **fields):
    return await update("traffic_evidence_snapshots", ident, fields, key_column="id")


async def delete_traffic_evidence_snapshot(ident):
    return await delete("traffic_evidence_snapshots", ident, key_column="id")
