from __future__ import annotations

import asyncio
import logging
from pathlib import Path
from dataclasses import dataclass, field
from datetime import datetime, timezone

log = logging.getLogger("deadfall.traffic")


@dataclass
class TrafficEntry:
    id: str
    host: str
    url: str
    method: str
    status: int
    content_type: str
    req_header: str
    resp_header: str
    req_body: bytes
    resp_body: bytes
    captured_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))
    task_id: int | None = None


class TrafficRecorder:
    def __init__(self, listen_addr: str = "127.0.0.1:8788", store=None, data_dir: str = "") -> None:
        self._addr = listen_addr
        self._store = store
        self._on_entry: list = []
        self._task: asyncio.Task | None = None
        self.capture_enabled = True
        self._writes: set[asyncio.Task] = set()
        self._ready = asyncio.Event()
        self._startup_error = None
        self._ca_dir = str(Path(data_dir) / "_ca") if data_dir else ""
        self.ca_cert = str(Path(self._ca_dir) / "mitmproxy-ca-cert.pem") if self._ca_dir else ""

    def on_entry(self, callback) -> None:
        self._on_entry.append(callback)

    async def start(self) -> None:
        if not self._addr:
            log.info("traffic proxy disabled (empty address)")
            return
        host, _, port_str = self._addr.rpartition(":")
        port = int(port_str)
        log.info("traffic proxy starting on %s:%d", host, port)
        self._task = asyncio.create_task(self._run_proxy(host, port))
        await asyncio.wait_for(self._ready.wait(), 15)
        if self._startup_error:
            raise self._startup_error

    async def stop(self) -> None:
        if self._task and not self._task.done():
            self._task.cancel()
            try:
                await self._task
            except asyncio.CancelledError:
                pass
        if self._writes:
            await asyncio.gather(*self._writes, return_exceptions=True)
        log.info("traffic proxy stopped")

    async def _run_proxy(self, host: str, port: int) -> None:
        try:
            from mitmproxy import options
            from mitmproxy.tools.dump import DumpMaster

            settings = {"listen_host": host, "listen_port": port, "ssl_insecure": True}
            if self._ca_dir:
                settings["confdir"] = self._ca_dir
            opts = options.Options(**settings)
            master = DumpMaster(opts, with_termlog=False, with_dumper=False)
            master.addons.add(self._MitmAddon(self))
            try:
                await master.run()
            finally:
                master.shutdown()
        except asyncio.CancelledError:
            raise
        except Exception as exc:
            self._startup_error = exc
            log.exception("traffic proxy error")
        finally:
            self._ready.set()

    class _MitmAddon:
        def __init__(self, recorder: TrafficRecorder) -> None:
            self._recorder = recorder
            self._paced = 0

        def running(self):
            self._recorder._ready.set()

        async def request(self, flow) -> None:
            # The recording listener stays stable while global egress settings
            # change. httpx also supports authenticated SOCKS upstreams.
            from deadfall.db.settings import get_setting
            from deadfall.traffic.pacing import parse_policy, next_delay_ms
            import httpx
            from mitmproxy.http import Response

            raw_task = flow.request.headers.pop("X-Deadfall-Task", None)
            if raw_task is not None:
                try:
                    flow.metadata["deadfall_task"] = int(raw_task)
                except (TypeError, ValueError):
                    pass

            policy = parse_policy({
                "mode": await get_setting("pacing_mode", "off"),
                "base_ms": await get_setting("pacing_base_ms", 0),
                "jitter_ms": await get_setting("pacing_jitter_ms", 0),
                "increment_ms": await get_setting("pacing_increment_ms", 0),
                "max_ms": await get_setting("pacing_max_ms", 0),
            })
            if policy.active:
                delay = next_delay_ms(policy, self._paced)
                self._paced += 1
                if delay > 0:
                    await asyncio.sleep(delay / 1000)

            upstream = await get_setting("global_proxy", "")
            if not upstream:
                return
            try:
                headers = [(k, v) for k, v in flow.request.headers.items(multi=True)
                           if k.lower() not in ("proxy-authorization", "proxy-connection")]
                async with httpx.AsyncClient(proxy=upstream, verify=False, trust_env=False, timeout=60) as client:
                    async with client.stream(
                        flow.request.method, flow.request.pretty_url, headers=headers,
                        content=flow.request.raw_content or b"",
                    ) as response:
                        raw = b"".join([part async for part in response.aiter_raw()])
                        flow.response = Response.make(response.status_code, raw, response.headers.raw)
            except httpx.HTTPError as exc:
                flow.response = Response.make(502, f"Upstream proxy failed: {type(exc).__name__}".encode())

        def response(self, flow) -> None:
            import uuid

            if not self._recorder.capture_enabled:
                return

            entry = TrafficEntry(
                id=str(uuid.uuid4()),
                host=flow.request.host,
                url=flow.request.pretty_url,
                method=flow.request.method,
                status=flow.response.status_code,
                content_type=flow.response.headers.get("content-type", ""),
                req_header=str(flow.request.headers),
                resp_header=str(flow.response.headers),
                req_body=flow.request.raw_content or b"",
                resp_body=flow.response.raw_content or b"",
                task_id=flow.metadata.get("deadfall_task"),
            )
            if self._recorder._store is not None:
                from deadfall.traffic.lifecycle import record
                job = asyncio.get_running_loop().create_task(record(self._recorder._store, entry))
                self._recorder._writes.add(job)

                def completed(task):
                    self._recorder._writes.discard(task)
                    if not task.cancelled() and task.exception():
                        log.error("traffic capture failed: %s", task.exception())

                job.add_done_callback(completed)
            for cb in self._recorder._on_entry:
                try:
                    cb(entry)
                except Exception:
                    pass
