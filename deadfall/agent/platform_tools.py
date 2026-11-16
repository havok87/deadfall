"""Host platform operations, subject to the ordinary saved binding and session controls."""
import json
from types import SimpleNamespace
from deadfall.agent.tools import Tool
from deadfall.db.connection import pool
from deadfall.db.records import get

DEFAULT_BINDINGS = {name:['auto'] for name in ('create_skill','update_skill_file','create_custom_tool','update_custom_tool','create_mcp','update_mcp','delete_assets_by_host')}
DEFAULT_BINDINGS.update(mcp_status=['auto','worker','pentest'],ask_operator=['worker','pentest'])
STR={'type':'string'}


def build_tools(*, skill_dir='', data_dir=''):
    from deadfall.server import routes_skills, routes_tools
    result=[]
    request=SimpleNamespace(app=SimpleNamespace(state=SimpleNamespace(skill_dir=skill_dir,data_dir=data_dir)))
    def add(name, description, properties, required, handler):
        async def execute(params):
            from fastapi import HTTPException
            try:
                value=await handler(params)
                return value if isinstance(value,str) else json.dumps(value,default=str)
            except HTTPException as exc:
                raise ValueError(str(exc.detail)) from exc
        result.append(Tool(name=name,description=description,input_schema={'type':'object','properties':properties,'required':required},execute=execute))
    async def create_skill(p):
        if not p.get('description','').strip():
            raise ValueError('description is required')
        return await routes_skills.create_skill(p,request)
    async def update_skill(p):
        return await routes_skills.write_file(p.get('name',''),p.get('file') or 'SKILL.md',p,request)
    async def update_custom(p):
        return await routes_tools.edit_custom(p.get('key',''),p)
    async def create_mcp(p):
        return await routes_tools.save_mcp({**p,'id':0})
    async def update_mcp(p):
        if not p.get('id') or not await get('mcp_servers',int(p['id'])):
            raise ValueError('MCP server not found')
        return await routes_tools.save_mcp(p)
    async def mcp_status(p):
        rows=await pool().fetch('SELECT m.id,m.name,m.transport,m.enabled,m.last_connect_at,m.last_connect_ok,m.last_connect_err,(SELECT count(*) FROM mcp_tools_cache c WHERE c.server_id=m.id) AS cached_tools FROM mcp_servers m ORDER BY m.id')
        return {'servers':[dict(row) for row in rows], 'instruction':'Report unavailable required servers to the operator.'}
    async def delete_host(p):
        from deadfall.db.asset_service import delete_by_host
        host=p.get('host','').strip().lower().rstrip('.')
        if not host or any(c in host for c in ('*','/',' ')):
            raise ValueError('exact host required')
        counts=await delete_by_host(host)
        return {'host':host,'deleted_by_type':counts,'deleted':sum(counts.values())}
    async def ask(p):
        from deadfall.server.ask_operator import ask_worker
        return await ask_worker(p,data_dir=data_dir)
    add('create_skill','Create a reusable skill with its manifest.',{'name':STR,'description':STR,'instructions':STR},['name','description'],create_skill)
    add('update_skill_file','Write a file within an existing skill.',{'name':STR,'file':STR,'content':STR},['name','content'],update_skill)
    custom={'key':STR,'kind':{'type':'string','enum':['shell','command','script','http']},'description':STR,'agents':{'type':'array','items':STR},'schema':{'type':'object'},'exec':{'type':'object'},'enabled':{'type':'boolean'},'deferred':{'type':'boolean'}}
    add('create_custom_tool','Create a saved custom tool; agent bindings control its availability.',custom,['key','kind','description','agents'],routes_tools.create_custom)
    add('update_custom_tool','Update an existing custom tool; preserve destination-bound secrets.',custom,['key'],update_custom)
    mcp={'name':STR,'transport':{'type':'string','enum':['stdio','http','sse']},'command':STR,'args':{'type':'array','items':STR},'env':{'type':'object'},'url':STR,'enabled':{'type':'boolean'},'insecure':{'type':'boolean'},'timeout_seconds':{'type':'integer'}}
    add('create_mcp','Create a server; tools require agent visibility authorization.',mcp,['name','transport'],create_mcp)
    add('update_mcp','Update a configured MCP server.',{**mcp,'id':{'type':'integer'}},['id'],update_mcp)
    add('mcp_status','Inspect configured server health and cached tool counts.',{},[],mcp_status)
    add('delete_assets_by_host','Permanently delete the exact host and its associated assets from the global asset library. A root domain includes its subdomains.',{'host':STR},['host'],delete_host)
    add('ask_operator','Request required human input, optionally with a screenshot; pause this intent until the operator replies. For an environmental block include the exact command and output needed.',{'question':STR,'image_path':STR},['question'],ask)
    return result


async def register(registry, agent_key, **paths):
    rows={row['key']:row for row in await pool().fetch('SELECT * FROM tools WHERE system')}
    for tool in build_tools(**paths):
        row=rows.get(tool.name)
        bindings=DEFAULT_BINDINGS[tool.name]
        if row:
            if not row['enabled']:
                continue
            bindings=json.loads(row['agents']) if isinstance(row['agents'],str) else row['agents']
            tool.description=row['description'] or tool.description
            schema=json.loads(row['schema']) if isinstance(row['schema'],str) else row['schema']
            tool.input_schema=schema or tool.input_schema
        if agent_key in (bindings or []):
            registry.register(tool)
