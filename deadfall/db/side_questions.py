"""Schema-aligned record operations; identifiers and JSON are handled centrally."""

from deadfall.db.records import get, select, insert, update, delete


async def get_side_question_session(ident):
    return await get("side_question_sessions", ident, key_column="session_key")


async def list_side_question_sessions(*, limit=50, offset=0, **filters):
    return await select("side_question_sessions", filters=filters, limit=limit, offset=offset)


async def create_side_question_session(**fields):
    return await insert("side_question_sessions", fields)


async def update_side_question_session(ident, **fields):
    return await update("side_question_sessions", ident, fields, key_column="session_key")


async def delete_side_question_session(ident):
    return await delete("side_question_sessions", ident, key_column="session_key")


async def get_side_question_request(ident):
    return await get("side_question_requests", ident, key_column="id")


async def list_side_question_requests(*, limit=50, offset=0, **filters):
    return await select("side_question_requests", filters=filters, limit=limit, offset=offset)


async def create_side_question_request(**fields):
    return await insert("side_question_requests", fields)


async def update_side_question_request(ident, **fields):
    return await update("side_question_requests", ident, fields, key_column="id")


async def delete_side_question_request(ident):
    return await delete("side_question_requests", ident, key_column="id")
