"""Schema-aligned record operations; identifiers and JSON are handled centrally."""

from deadfall.db.records import get, select, insert, update, delete


async def get_intercept_rule(ident):
    return await get("intercept_rules", ident, key_column="id")


async def list_intercept_rules(*, limit=50, offset=0, **filters):
    return await select("intercept_rules", filters=filters, limit=limit, offset=offset)


async def create_intercept_rule(**fields):
    return await insert("intercept_rules", fields)


async def update_intercept_rule(ident, **fields):
    return await update("intercept_rules", ident, fields, key_column="id")


async def delete_intercept_rule(ident):
    return await delete("intercept_rules", ident, key_column="id")


async def get_intercept_pending(ident):
    return await get("intercept_pending", ident, key_column="id")


async def list_intercept_pending(*, limit=50, offset=0, **filters):
    return await select("intercept_pending", filters=filters, limit=limit, offset=offset)


async def create_intercept_pending(**fields):
    return await insert("intercept_pending", fields)


async def update_intercept_pending(ident, **fields):
    return await update("intercept_pending", ident, fields, key_column="id")


async def delete_intercept_pending(ident):
    return await delete("intercept_pending", ident, key_column="id")


async def get_asset_intercept_rule(ident):
    return await get("asset_intercept_rules", ident, key_column="id")


async def list_asset_intercept_rules(*, limit=50, offset=0, **filters):
    return await select("asset_intercept_rules", filters=filters, limit=limit, offset=offset)


async def create_asset_intercept_rule(**fields):
    return await insert("asset_intercept_rules", fields)


async def update_asset_intercept_rule(ident, **fields):
    return await update("asset_intercept_rules", ident, fields, key_column="id")


async def delete_asset_intercept_rule(ident):
    return await delete("asset_intercept_rules", ident, key_column="id")


async def get_task_intercept_rule(ident):
    return await get("task_intercept_rules", ident, key_column="id")


async def list_task_intercept_rules(*, limit=50, offset=0, **filters):
    return await select("task_intercept_rules", filters=filters, limit=limit, offset=offset)


async def create_task_intercept_rule(**fields):
    return await insert("task_intercept_rules", fields)


async def update_task_intercept_rule(ident, **fields):
    return await update("task_intercept_rules", ident, fields, key_column="id")


async def delete_task_intercept_rule(ident):
    return await delete("task_intercept_rules", ident, key_column="id")
