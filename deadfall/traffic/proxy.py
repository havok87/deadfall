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
    stream_messages: list[dict] = field(default_factory=list)
    stream_state: dict = field(default_factory=dict)
    rewrites: list[dict] = field(default_factory=list)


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
        self._streams = set()
        self._socks_tunnels = {}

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
        for tunnel in tuple(self._socks_tunnels.values()):
            await tunnel.close()
        self._socks_tunnels.clear()
        for stream in tuple(self._streams):
            stream.finish(complete=False, error="recorder stopped before stream completed")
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
            opts.update(connection_strategy="lazy")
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
            self._marked = set()

        def running(self):
            self._recorder._ready.set()

        def next_layer(self, nextlayer):
            from deadfall.traffic.http_upstream import install_forwarding_layer
            install_forwarding_layer(nextlayer)

        def _strip_marker(self, flow):
            from deadfall.agent.egress import is_pace_marker
            value = flow.request.headers.pop("Proxy-Authorization", "")
            if is_pace_marker(value):
                self._marked.add(flow.client_conn.id)

        async def http_connect(self, flow):
            self._strip_marker(flow)

        def client_disconnected(self, client):
            self._marked.discard(client.id)

        async def server_connect(self, data):
            from deadfall.db.settings import get_setting
            from deadfall.traffic.socks_tunnel import SocksTunnel
            from deadfall.traffic.pinned_tunnel import is_pinned_tunnel
            if is_pinned_tunnel(data.server.address):
                return  # Its approved destination was already dialed directly.
            proxy = await get_setting("global_proxy", "")
            if not proxy.startswith(("socks5://", "socks5h://")):
                return
            try:
                tunnel = await SocksTunnel.open(proxy, data.server.address)
                self._recorder._socks_tunnels[data.server.id] = tunnel
                if data.server.tls and not data.server.sni:
                    data.server.sni = tunnel.destination[0]
                data.server.address = tunnel.address
            except Exception as exc:
                data.server.error = f"SOCKS connection failed: {type(exc).__name__}"

        async def server_disconnected(self, data):
            tunnel = self._recorder._socks_tunnels.pop(data.server.id, None)
            if tunnel:
                await tunnel.close()

        async def server_connect_error(self, data):
            await self.server_disconnected(data)

        async def requestheaders(self, flow):
            self._strip_marker(flow)
            if flow.request.method != "CONNECT" and flow.client_conn.id in self._marked:
                from deadfall.egress import current, host_key
                try:
                    async with asyncio.timeout(30):
                        await current().wait(host_key(flow.request.pretty_url))
                except TimeoutError:
                    log.warning("shell proxy pacing wait expired; forwarding request")

        async def request(self, flow) -> None:
            # The recording listener stays stable while global egress settings
            # change. SOCKS uses a raw tunnel at server_connect, keeping the same
            # native streaming and upgrade paths as direct connections.
            from deadfall.db.settings import get_setting
            from deadfall.traffic.pacing import parse_policy, next_delay_ms
            from mitmproxy.http import Response

            raw_task = flow.request.headers.pop("X-Deadfall-Task", None)
            original = flow.request.headers.pop("X-Deadfall-Original-URL", None)
            if original:
                flow.metadata["deadfall_original_url"] = original
            if raw_task is not None:
                try:
                    flow.metadata["deadfall_task"] = int(raw_task)
                except (TypeError, ValueError):
                    pass

            task_id = flow.metadata.get("deadfall_task")
            if task_id:
                try:
                    from deadfall.db.connection import pool as db_pool
                    from deadfall.db.records import decoded
                    from deadfall.guard.egress_grants import is_target_granted, record_egress_decision

                    grants = [
                        decoded(r)
                        for r in await db_pool().fetch(
                            "SELECT * FROM task_egress_grants WHERE task_id = $1 AND status = 'approved'",
                            task_id,
                        )
                    ]
                    if grants:
                        host = (flow.request.host or "").lower()
                        port = int(flow.request.port or 0)
                        hit = is_target_granted(grants, host=host)
                        if hit is None:
                            reason = f"host {host} is not in operator-approved egress allowlist"
                            await record_egress_decision(
                                task_id, host=host, port=port, decision="deny", reason=reason, source="capture_proxy"
                            )
                            flow.response = Response.make(403, f"Egress blocked: {reason}".encode("utf-8"))
                            return
                        await record_egress_decision(
                            task_id,
                            host=host,
                            port=port,
                            decision="allow",
                            reason=f"matched grant #{hit['id']}",
                            source="capture_proxy",
                        )
                except Exception:
                    log.debug("egress grant check skipped in capture proxy", exc_info=True)

            await self._apply_request_transforms(flow)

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
            from deadfall.traffic.pinned_tunnel import is_pinned_tunnel
            if is_pinned_tunnel((flow.request.host, flow.request.port)):
                upstream = ""  # Do not reroute an established approved bridge.
            # Never mutate the previous request's connected Server: it belongs
            # to mitmproxy's connection pool and may still carry an active stream.
            from mitmproxy.connection import Server
            flow.server_conn = Server(address=(flow.request.host, flow.request.port))
            flow.request.headers.pop("Proxy-Authorization", None)
            flow.request.authority = ""
            flow.metadata["deadfall_upstream"] = upstream
            if not upstream:
                return
            from urllib.parse import urlsplit
            parsed = urlsplit(upstream)
            if parsed.scheme in ("http", "https"):
                flow.server_conn.via = (parsed.scheme, (parsed.hostname, parsed.port or (443 if parsed.scheme == "https" else 80)))
                if flow.request.scheme == "http":
                    from deadfall.traffic.http_upstream import authorization
                    from mitmproxy.net.http.url import hostport
                    flow.request.authority = hostport("http", flow.request.host, flow.request.port)
                    auth = authorization(upstream)
                    if auth:
                        flow.request.headers["Proxy-Authorization"] = auth
                return
            if parsed.scheme not in ("socks5", "socks5h"):
                flow.response = Response.make(502, b"Unsupported upstream proxy scheme")

        @staticmethod
        def _set_headers(hdrs, pairs: list[tuple[str, str]]) -> None:
            if hasattr(hdrs, "clear") and hasattr(hdrs, "add"):
                hdrs.clear()
                for k, v in pairs:
                    hdrs.add(k, v)
            else:
                hdrs.clear()
                for k, v in pairs:
                    hdrs[k] = v

        async def _apply_request_transforms(self, flow) -> None:
            from deadfall.traffic.hookvm import apply_hooks, load_enabled_hooks
            from deadfall.traffic.rewrites import apply_request_rules, load_enabled_rewrite_rules

            provenance = list(flow.metadata.get("deadfall_rewrites") or [])
            try:
                method = flow.request.method
                url = flow.metadata.get("deadfall_original_url") or flow.request.pretty_url
                headers = list(flow.request.headers.items(multi=True))
                body = flow.request.raw_content or b""

                rules = await load_enabled_rewrite_rules()
                if rules:
                    new_method, new_url, new_headers, new_body, applied = apply_request_rules(
                        rules, method=method, url=url, headers=headers, body=body
                    )
                    if applied:
                        method, url, headers, body = new_method, new_url, new_headers, new_body
                        provenance.extend(applied)

                hooks = await load_enabled_hooks()
                if hooks:
                    method, url, _, headers, body, hook_applied = apply_hooks(
                        hooks,
                        phase="request",
                        method=method,
                        url=url,
                        headers=headers,
                        body=body,
                    )
                    provenance.extend(hook_applied)

                if provenance:
                    flow.metadata["deadfall_rewrites"] = provenance
                    flow.request.method = method
                    if hasattr(flow.request, "url") and not flow.metadata.get("deadfall_original_url"):
                        flow.request.url = url
                    elif flow.metadata.get("deadfall_original_url"):
                        flow.metadata["deadfall_original_url"] = url
                    self._set_headers(flow.request.headers, headers)
                    if body != (flow.request.raw_content or b""):
                        flow.request.raw_content = body
                        if "content-length" in {k.lower() for k, _ in headers}:
                            flow.request.headers["Content-Length"] = str(len(body))
            except Exception:
                log.exception("request rewrite/hook pipeline failed; forwarding original request")

        def _apply_response_transforms(self, flow) -> None:
            from urllib.parse import urlsplit
            from deadfall.traffic.hookvm import apply_hooks, get_cached_hooks
            from deadfall.traffic.rewrites import apply_response_rules, get_cached_rewrite_rules

            provenance = list(flow.metadata.get("deadfall_rewrites") or [])
            try:
                rules = get_cached_rewrite_rules()
                hooks = [
                    h
                    for h in get_cached_hooks()
                    if (h.get("phase") or "request").lower() in ("response", "both")
                ]
                if not rules and not hooks:
                    return

                url = flow.metadata.get("deadfall_original_url") or flow.request.pretty_url
                parsed = urlsplit(url)
                host = (parsed.hostname or flow.request.host or "").lower()
                path = (parsed.path or "/") + (f"?{parsed.query}" if parsed.query else "")
                method = flow.request.method
                status = int(flow.response.status_code)
                if hasattr(flow.response.headers, "items"):
                    try:
                        headers = list(flow.response.headers.items(multi=True))
                    except TypeError:
                        headers = list(flow.response.headers.items())
                else:
                    headers = []
                orig_body = flow.response.raw_content or b""
                body = orig_body
                used_decoded_content = False
                if flow.response.headers.get("content-encoding") and hasattr(type(flow.response), "content"):
                    try:
                        body = flow.response.content or b""
                        used_decoded_content = True
                    except Exception:
                        body = orig_body
                initial_body = body

                resp_applied: list[dict] = []
                if rules:
                    new_status, new_headers, new_body, applied = apply_response_rules(
                        rules,
                        host=host,
                        path=path,
                        method=method,
                        status=status,
                        headers=headers,
                        body=body,
                    )
                    if applied:
                        status, headers, body = new_status, new_headers, new_body
                        resp_applied.extend(applied)

                if hooks:
                    _, _, status, headers, body, hook_applied = apply_hooks(
                        hooks,
                        phase="response",
                        method=method,
                        url=url,
                        status=status,
                        headers=headers,
                        body=body,
                    )
                    resp_applied.extend(hook_applied)

                if resp_applied:
                    provenance.extend(resp_applied)
                    flow.metadata["deadfall_rewrites"] = provenance
                    flow.response.status_code = status
                    self._set_headers(flow.response.headers, headers)
                    if body != initial_body:
                        if used_decoded_content and hasattr(type(flow.response), "content"):
                            flow.response.content = body
                        else:
                            flow.response.raw_content = body
                            if "content-length" in {k.lower() for k, _ in headers}:
                                flow.response.headers["Content-Length"] = str(len(body))
            except Exception:
                log.exception("response rewrite/hook pipeline failed; forwarding original response")

        def _entry(self, flow):
            import uuid
            from urllib.parse import urlsplit
            url = flow.metadata.get("deadfall_original_url", flow.request.pretty_url)
            return TrafficEntry(
                id=str(uuid.uuid4()),
                host=urlsplit(url).hostname or flow.request.host,
                url=url,
                method=flow.request.method,
                status=flow.response.status_code,
                content_type=flow.response.headers.get("content-type", ""),
                req_header="\n".join(f"{k}: {v}" for k, v in flow.request.headers.items(multi=True)
                                     if k.lower() != "proxy-authorization"),
                resp_header=str(flow.response.headers),
                req_body=flow.request.raw_content or b"",
                resp_body=flow.response.raw_content or b"",
                task_id=flow.metadata.get("deadfall_task"),
                rewrites=list(flow.metadata.get("deadfall_rewrites") or []),
            )

        def responseheaders(self, flow):
            if not self._recorder.capture_enabled:
                return
            ct = flow.response.headers.get("content-type", "").lower()
            if "text/event-stream" in ct:
                from deadfall.traffic.streams import StreamCapture, SSEParser, SSEDecoder
                capture = StreamCapture(self._recorder, self._entry(flow))
                self._recorder._streams.add(capture)
                flow.metadata["deadfall_stream"] = capture
                try:
                    parser = SSEDecoder(SSEParser(capture.message), flow.response.headers.get("content-encoding", ""))
                except Exception:
                    log.exception("SSE decoder unavailable; forwarding continues")
                    capture.finish(complete=False, error="SSE decoder unavailable")
                    self._recorder._streams.discard(capture)
                    flow.response.stream = True
                    return
                flow.metadata["deadfall_sse"] = parser
                def forward(chunk):
                    if capture.closed:
                        return chunk
                    try:
                        if chunk:
                            parser.feed(chunk)
                        else:
                            parser.finish()
                            # The response hook confirms a clean HTTP end. An
                            # empty chunk can precede a transport error.
                    except Exception:
                        log.exception("SSE capture failed; forwarding continues")
                        capture.finish(complete=False, error="SSE decoding failed")
                        self._recorder._streams.discard(capture)
                    return chunk
                flow.response.stream = forward

        def websocket_start(self, flow):
            if not self._recorder.capture_enabled:
                return
            from deadfall.traffic.streams import StreamCapture
            entry = self._entry(flow)
            entry.content_type = "websocket"
            capture = StreamCapture(self._recorder, entry)
            flow.metadata["deadfall_stream"] = capture
            self._recorder._streams.add(capture)

        def websocket_message(self, flow):
            capture = flow.metadata.get("deadfall_stream")
            if capture and flow.websocket:
                try:
                    for message in flow.websocket.messages:
                        capture.message(message.content, "c2s" if message.from_client else "s2c", int(message.type))
                except Exception:
                    log.exception("WebSocket capture failed; forwarding continues")
                    capture.finish(complete=False, error="WebSocket capture failed")
                finally:
                    # The proxy layer retains the current message separately
                    # while forwarding. Prevent its history from growing forever.
                    flow.websocket.messages.clear()

        def websocket_end(self, flow):
            self.websocket_message(flow)
            capture = flow.metadata.get("deadfall_stream")
            if capture:
                clean = not flow.error and flow.websocket and flow.websocket.close_code in (1000, 1001)
                capture.finish(complete=bool(clean), error="" if clean else "WebSocket closed abnormally")
                self._recorder._streams.discard(capture)

        def error(self, flow):
            capture = flow.metadata.get("deadfall_stream")
            if capture:
                parser = flow.metadata.get("deadfall_sse")
                if parser:
                    # Retain any observed partial event without asserting that
                    # its compressed frame or HTTP message ended successfully.
                    parser.parser.finish()
                capture.finish(complete=False, error="stream connection failed")
                self._recorder._streams.discard(capture)

        def response(self, flow) -> None:
            capture = flow.metadata.get("deadfall_stream")
            if capture:
                capture.finish()
                self._recorder._streams.discard(capture)
                return
            if flow.response.status_code != 101:
                self._apply_response_transforms(flow)
            if not self._recorder.capture_enabled or flow.metadata.get("deadfall_stream") or flow.response.status_code == 101:
                return
            entry = self._entry(flow)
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
