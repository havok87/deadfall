"""Schema-aligned record operations; identifiers and JSON are handled centrally."""

from deadfall.db.records import get, select, insert, update, delete


async def get_notification_channel(ident):
    return await get("notification_channels", ident, key_column="id")


async def list_notification_channels(*, limit=50, offset=0, **filters):
    return await select("notification_channels", filters=filters, limit=limit, offset=offset)


async def create_notification_channel(**fields):
    return await insert("notification_channels", fields)


async def update_notification_channel(ident, **fields):
    return await update("notification_channels", ident, fields, key_column="id")


async def delete_notification_channel(ident):
    return await delete("notification_channels", ident, key_column="id")


async def get_notification_event(ident):
    return await get("notification_events", ident, key_column="id")


async def list_notification_events(*, limit=50, offset=0, **filters):
    return await select("notification_events", filters=filters, limit=limit, offset=offset)


async def create_notification_event(**fields):
    return await insert("notification_events", fields)


async def update_notification_event(ident, **fields):
    return await update("notification_events", ident, fields, key_column="id")


async def delete_notification_event(ident):
    return await delete("notification_events", ident, key_column="id")


async def get_notification_delivery(ident):
    return await get("notification_deliveries", ident, key_column="id")


async def list_notification_deliverys(*, limit=50, offset=0, **filters):
    return await select("notification_deliveries", filters=filters, limit=limit, offset=offset)


async def create_notification_delivery(**fields):
    return await insert("notification_deliveries", fields)


async def update_notification_delivery(ident, **fields):
    return await update("notification_deliveries", ident, fields, key_column="id")


async def delete_notification_delivery(ident):
    return await delete("notification_deliveries", ident, key_column="id")
