"""Web-search backends shared by the editor test and agent tool."""

import json
from html.parser import HTMLParser
from urllib.parse import parse_qs, urlparse

import httpx

from deadfall.agent.tools import Tool
from deadfall.db.connection import pool
from deadfall.db.settings import get_setting


class SearchHTML(HTMLParser):
    def __init__(self):
        super().__init__()
        self.results = []
        self.active = None

    def handle_starttag(self, tag, attrs):
        attrs = dict(attrs)
        if tag == "a" and "result__a" in attrs.get("class", ""):
            href = attrs.get("href", "")
            href = parse_qs(urlparse(href).query).get("uddg", [href])[0]
            self.active = {"title": "", "url": href}
            self.results.append(self.active)

    def handle_data(self, data):
        if self.active is not None:
            self.active["title"] += data

    def handle_endtag(self, tag):
        if tag == "a":
            self.active = None


async def search(params):
    query = str(params.get("query") or "").strip()
    if not query:
        raise ValueError("query is required")
    backend = params.get("backend") or await get_setting("web_search_backend", "ddgs")
    proxy = params.get("proxy", await get_setting("web_search_proxy", ""))
    count = max(1, min(int(params.get("count", params.get("limit", 5))), 20))
    async with httpx.AsyncClient(
        proxy=proxy or None, timeout=120 if backend == "deepseek" else 30, follow_redirects=True, trust_env=False,
    ) as client:
        if backend == "ddgs":
            response = await client.get("https://html.duckduckgo.com/html/", params={"q": query})
            response.raise_for_status()
            parser = SearchHTML()
            parser.feed(response.text)
            results = parser.results[:count]
        elif backend in ("brave", "brave-free"):
            key = params.get("brave_search_api_key") or await get_setting("brave_search_api_key", "")
            if not key:
                raise ValueError("Brave API key required")
            response = await client.get(
                "https://api.search.brave.com/res/v1/web/search",
                headers={"X-Subscription-Token": key},
                params={"q": query, "count": count},
            )
            response.raise_for_status()
            results = response.json().get("web", {}).get("results", [])
        elif backend == "tavily":
            key = params.get("tavily_search_api_key") or await get_setting("tavily_search_api_key", "")
            if not key:
                raise ValueError("Tavily API key required")
            response = await client.post(
                "https://api.tavily.com/search", json={"api_key": key, "query": query, "max_results": count}
            )
            response.raise_for_status()
            results = response.json().get("results", [])
        elif backend == "keenable":
            import os

            key = params.get("keenable_search_api_key") or await get_setting("keenable_search_api_key", "")
            if not key:
                raise ValueError("Keenable API key required")
            endpoint_url = (
                os.environ.get("DEADFALL_KEENABLE_URL")
                or os.environ.get("ARTEX_KEENABLE_URL")
                or "https://api.keenable.ai/v1/search"
            ).strip()
            response = await client.post(
                endpoint_url,
                headers={"Authorization": f"Bearer {key}"},
                json={"query": query, "limit": count},
            )
            response.raise_for_status()
            payload = response.json()
            results = payload.get("results", payload.get("data", [])) if isinstance(payload, dict) else []
            results = results[:count]
        elif backend == "deepseek":
            row = await pool().fetchrow("SELECT * FROM llm_profiles ORDER BY is_default DESC,priority DESC,id LIMIT 1")
            if not row:
                raise ValueError("DeepSeek search requires an active LLM profile")
            base = (row["base_url"] or "").rstrip("/")
            if not base:
                raise ValueError("DeepSeek search requires an active profile with a base URL")
            url = base + ("/messages" if base.endswith("/v1") else "/v1/messages")
            response = await client.post(
                url,
                headers={"x-api-key": row["api_key"], "anthropic-version": "2023-06-01"},
                json={
                    "model": row["model"],
                    "max_tokens": 2048,
                    "messages": [{"role": "user", "content": query}],
                    "tools": [{"type": "web_search_20250305", "name": "web_search", "max_uses": 3}],
                },
            )
            response.raise_for_status()
            data = response.json()
            results = [
                item
                for block in data.get("content", []) if block.get("type") == "web_search_tool_result"
                for item in (block.get("content") if isinstance(block.get("content"), list) else [])
                if item.get("type") == "web_search_result" and item.get("url")
            ][:count]
        else:
            raise ValueError("unsupported search backend")
    return {"backend": backend, "results": results}


def search_tool():
    async def execute(params):
        return json.dumps(await search(params), default=str)

    return Tool(
        "web_search",
        "Search the web for public information using the configured search backend.",
        {
            "type": "object",
            "properties": {"query": {"type": "string"}, "count": {"type": "integer"}},
            "required": ["query"],
        },
        execute,
    )
