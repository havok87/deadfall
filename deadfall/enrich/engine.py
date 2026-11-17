from __future__ import annotations

import asyncio
import html
import logging
import re
import time

import httpx

from deadfall.db.assets import upsert_http_service, upsert_ip, upsert_subdomain
from deadfall.enrich.dns import async_resolve

log = logging.getLogger("deadfall.enrich.engine")


class EnrichEngine:
    def __init__(
        self,
        *,
        proxy_addr: str = "",
        workers: int = 4,
        cooldown_seconds: float = 300.0,
    ) -> None:
        self._proxy_addr = proxy_addr
        self._workers = workers
        self._cooldown = cooldown_seconds
        self._queue: asyncio.Queue[tuple[str, int, str]] = asyncio.Queue(maxsize=1024)
        self._tasks: list[asyncio.Task[None]] = []
        self._seen: dict[str, float] = {}

    async def start(self) -> None:
        for i in range(self._workers):
            self._tasks.append(asyncio.create_task(self._worker(i)))
        log.info("enrichment engine started with %d workers", self._workers)

    async def stop(self) -> None:
        for t in self._tasks:
            t.cancel()
        await asyncio.gather(*self._tasks, return_exceptions=True)
        self._tasks.clear()
        log.info("enrichment engine stopped")

    def resolve_domain(self, asset_id: int, host: str) -> None:
        try:
            self._queue.put_nowait(("dns", asset_id, host))
        except asyncio.QueueFull:
            log.warning("enrichment queue full, dropping dns job for %s", host)

    def probe_site(self, asset_id: int, url: str) -> None:
        try:
            self._queue.put_nowait(("http", asset_id, url))
        except asyncio.QueueFull:
            log.warning("enrichment queue full, dropping http job for %s", url)

    async def _worker(self, idx: int) -> None:
        while True:
            kind, asset_id, arg = await self._queue.get()
            key = f"{kind}:{asset_id}"
            now = time.monotonic()
            if key in self._seen and now - self._seen[key] < self._cooldown:
                self._queue.task_done()
                continue
            self._seen[key] = now
            try:
                if kind == "dns":
                    await self._do_dns(asset_id, arg)
                elif kind == "http":
                    await self._do_http(asset_id, arg)
            except Exception:
                log.exception("worker-%d failed %s job for asset %d", idx, kind, asset_id)
            finally:
                self._queue.task_done()

    async def _do_dns(self, asset_id: int, host: str) -> None:
        results = await async_resolve(host, ["A", "AAAA", "CNAME"])
        for r in results:
            if r.record_type in ("A", "AAAA"):
                for ip in r.values:
                    await upsert_ip(ip, bound_domains=[host])
            await upsert_subdomain(host, r.record_type, r.values)

    async def _do_http(self, asset_id: int, url: str) -> None:
        from deadfall.agent.egress import execution_proxy
        from deadfall.egress import transport
        proxy = await execution_proxy() or None
        async with httpx.AsyncClient(
            transport=transport("enrich", proxy=proxy, verify=False),
            trust_env=False,
            follow_redirects=False,
            headers={"User-Agent": "deadfall-enrich/1.0"},
        ) as client:
            async with client.stream("GET", url, timeout=15.0) as resp:
                body = bytearray()
                async for chunk in resp.aiter_bytes(chunk_size=65536):
                    body.extend(chunk[: (1 << 20) - len(body)])
                    if len(body) >= 1 << 20:
                        break
                status_code = resp.status_code

        title = ""
        match = re.search(r"<title[^>]*>(.*?)</title>", body.decode("utf-8", "replace"), re.IGNORECASE | re.DOTALL)
        if match:
            title = html.unescape(match.group(1)).strip()

        await upsert_http_service(
            url,
            status_code=status_code,
            content_length=len(body),
            page_title=title,
        )
