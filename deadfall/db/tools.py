"""Schema-aligned record operations; identifiers and JSON are handled centrally."""

from deadfall.db.records import get, select, insert, update, delete


async def get_tool(ident):
    return await get("tools", ident, key_column="key")


async def list_tools(*, limit=50, offset=0, **filters):
    return await select("tools", filters=filters, limit=limit, offset=offset)


async def create_tool(**fields):
    return await insert("tools", fields)


async def update_tool(ident, **fields):
    return await update("tools", ident, fields, key_column="key")


async def delete_tool(ident):
    return await delete("tools", ident, key_column="key")


async def get_mcp_server(ident):
    return await get("mcp_servers", ident, key_column="id")


async def list_mcp_servers(*, limit=50, offset=0, **filters):
    return await select("mcp_servers", filters=filters, limit=limit, offset=offset)


async def create_mcp_server(**fields):
    return await insert("mcp_servers", fields)


async def update_mcp_server(ident, **fields):
    return await update("mcp_servers", ident, fields, key_column="id")


async def delete_mcp_server(ident):
    return await delete("mcp_servers", ident, key_column="id")


async def get_mcp_tools_cache_entry(ident):
    return await get("mcp_tools_cache", ident, key_column="id")


async def list_mcp_tools_cache(*, limit=50, offset=0, **filters):
    return await select("mcp_tools_cache", filters=filters, limit=limit, offset=offset)


async def create_mcp_tools_cache_entry(**fields):
    return await insert("mcp_tools_cache", fields)


async def update_mcp_tools_cache_entry(ident, **fields):
    return await update("mcp_tools_cache", ident, fields, key_column="id")


async def delete_mcp_tools_cache_entry(ident):
    return await delete("mcp_tools_cache", ident, key_column="id")


async def get_tool_usage(ident):
    return await get("tool_usage", ident, key_column="id")


async def list_tool_usage(*, limit=50, offset=0, **filters):
    return await select("tool_usage", filters=filters, limit=limit, offset=offset)


async def create_tool_usage(**fields):
    return await insert("tool_usage", fields)


async def update_tool_usage(ident, **fields):
    return await update("tool_usage", ident, fields, key_column="id")


async def delete_tool_usage(ident):
    return await delete("tool_usage", ident, key_column="id")


async def get_skill_usage(ident):
    return await get("skill_usage", ident, key_column="id")


async def list_skill_usage(*, limit=50, offset=0, **filters):
    return await select("skill_usage", filters=filters, limit=limit, offset=offset)


async def create_skill_usage(**fields):
    return await insert("skill_usage", fields)


async def update_skill_usage(ident, **fields):
    return await update("skill_usage", ident, fields, key_column="id")


async def delete_skill_usage(ident):
    return await delete("skill_usage", ident, key_column="id")


from deadfall.db.records import composite_delete


async def delete_mcp_tools_cache_by_server(mcp_server_id):
    return await composite_delete("mcp_tools_cache", {"server_id": mcp_server_id})
