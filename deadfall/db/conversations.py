"""Schema-aligned record operations; identifiers and JSON are handled centrally."""

from deadfall.db.records import get, select, insert, update, delete


async def get_conversation(ident):
    return await get("conversations", ident, key_column="id")


async def list_conversations(*, limit=50, offset=0, **filters):
    return await select("conversations", filters=filters, limit=limit, offset=offset)


async def create_conversation(**fields):
    return await insert("conversations", fields)


async def update_conversation(ident, **fields):
    return await update("conversations", ident, fields, key_column="id")


async def delete_conversation(ident):
    return await delete("conversations", ident, key_column="id")


async def get_conversation_activity(ident):
    return await get("conversation_activities", ident, key_column="id")


async def list_conversation_activities(*, limit=50, offset=0, **filters):
    return await select("conversation_activities", filters=filters, limit=limit, offset=offset)


async def create_conversation_activity(**fields):
    return await insert("conversation_activities", fields)


async def update_conversation_activity(ident, **fields):
    return await update("conversation_activities", ident, fields, key_column="id")


async def delete_conversation_activity(ident):
    return await delete("conversation_activities", ident, key_column="id")
