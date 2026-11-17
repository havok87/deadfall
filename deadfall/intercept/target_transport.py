"""URL/redirect and connect-time enforcement for platform HTTP clients."""
from __future__ import annotations

import httpcore
import httpx
from httpcore._backends.auto import AutoBackend

from deadfall.intercept import targets


class PinnedBackend(httpcore.AsyncNetworkBackend):
    def __init__(self, tool, scoped):
        self.tool, self.scoped = tool, scoped
        self.base = AutoBackend()

    async def connect_tcp(self, host, port, timeout=None, local_address=None, socket_options=None):
        ref = targets.scope_ref()
        if self.scoped and ref is None:
            raise targets.TargetError("TARGET_GATE_UNAVAILABLE", "execution scope was lost before connection")
        checks = await targets.check(self.tool, {"dial": f"{host}:{port}"}, targets=[targets.normalize(host, port)])
        ips = checks[0]["ips"] if checks else None
        last = None
        for address in ips or [host]:
            try:
                return await self.base.connect_tcp(address, port, timeout, local_address, socket_options)
            except (httpcore.ConnectError, httpcore.ConnectTimeout) as exc:
                last = exc
        raise last

    async def connect_unix_socket(self, *args, **kwargs):
        raise targets.TargetError("TARGET_GATE_UNAVAILABLE", "target HTTP does not use Unix sockets")

    async def sleep(self, seconds):
        await self.base.sleep(seconds)


class PinnedTransport(httpx.AsyncHTTPTransport):
    def __init__(self, tool, *, proxy=None, verify=True):
        super().__init__(proxy=proxy, verify=verify, trust_env=False,
                         limits=httpx.Limits(max_keepalive_connections=0))
        self.tool, self.proxy = tool, proxy
        self._tunnels = set()
        self.scoped = targets.scope_ref() is not None
        # httpcore exposes the backend constructor argument; HTTPX does not.
        # Replace it before any connection is created, retaining HTTPX's SSL,
        # proxy and exception mapping behavior.
        self._pool._network_backend = PinnedBackend(tool, self.scoped)

    async def handle_async_request(self, request):
        if self.scoped and targets.scope_ref() is None:
            raise targets.TargetError("TARGET_GATE_UNAVAILABLE", "execution scope was lost before request")
        checks = await targets.check(self.tool, {"url": str(request.url)}, targets=[targets.normalize(str(request.url))])
        from deadfall.agent.egress import _uses_recording
        # The recorder connects on our behalf. Give it the exact checked address;
        # preserve Host and TLS SNI, and keep the original URL as capture metadata.
        # An external upstream proxy is explicitly name-only instead.
        ips = checks[0]["ips"] if checks else None
        if self.proxy and _uses_recording(str(self.proxy)) and ips:
            from deadfall.traffic.pinned_tunnel import PinnedTunnel, TunnelResponseStream
            # Dial once, with address fallback before any request bytes are sent.
            # The recorder receives a one-connection raw bridge; it never
            # resolves the target hostname or tries an unapproved address.
            timeout = request.extensions.get("timeout", {}).get("connect", 5)
            tunnel = await PinnedTunnel.open(ips, request.url.port or (443 if request.url.scheme == "https" else 80), timeout)
            self._tunnels.add(tunnel)
            async def close():
                self._tunnels.discard(tunnel)
                await tunnel.close()
            original_url = str(request.url)
            headers = httpx.Headers(request.headers)
            headers["Host"] = request.headers.get("Host", request.url.netloc.decode())
            headers["X-Deadfall-Original-URL"] = original_url
            request = httpx.Request(request.method, request.url.copy_with(host=tunnel.address[0], port=tunnel.address[1]),
                                    headers=headers, stream=request.stream,
                                    extensions={**request.extensions, "sni_hostname": request.url.host})
            try:
                response = await super().handle_async_request(request)
            except BaseException:
                await close()
                raise
            response.stream = TunnelResponseStream(response.stream, close)
            return response
        return await super().handle_async_request(request)

    async def aclose(self):
        try:
            await super().aclose()
        finally:
            for tunnel in tuple(self._tunnels):
                self._tunnels.discard(tunnel)
                await tunnel.close()


class TargetTransport(httpx.AsyncBaseTransport):
    def __init__(self, base, tool, proxy=None):
        self.base, self.tool, self.proxy = base, tool, proxy or ""

    async def handle_async_request(self, request):
        # Runs on every hop and before cache/coalescing, so revoked approvals
        # and changed rule/exemption state cannot be bypassed by a cached result.
        token = targets.connection_proxy.set(self.proxy)
        try:
            await targets.check(self.tool, {"url": str(request.url)}, targets=[targets.normalize(str(request.url))])
            return await self.base.handle_async_request(request)
        finally:
            targets.connection_proxy.reset(token)

    async def aclose(self):
        await self.base.aclose()
