"""A request-owned raw bridge with connection fallback only among approved IPs."""
from __future__ import annotations

import asyncio
import ipaddress

import httpx

from deadfall.traffic.socks_tunnel import SocksTunnel

_active = {}


def is_pinned_tunnel(address):
    return address in _active


class PinnedTunnel(SocksTunnel):
    @classmethod
    async def open(cls, addresses, port, timeout=5):
        # Validate the whole set before opening anything; never resolve a name.
        addresses = [str(ipaddress.ip_address(address)) for address in addresses]
        tunnel = cls((addresses[0], port))
        try:
            last = None
            for address in addresses:
                try:
                    async with asyncio.timeout(timeout):
                        tunnel.reader, tunnel.writer = await asyncio.open_connection(address, port)
                    tunnel.destination = (address, port)
                    break
                except (OSError, TimeoutError) as exc:
                    last = exc
            if tunnel.writer is None:
                error = httpx.ConnectTimeout if isinstance(last, TimeoutError) else httpx.ConnectError
                raise error("could not connect to any approved target address") from last
            tunnel.server = await asyncio.start_server(tunnel._accept, "127.0.0.1", 0, limit=65536)
            tunnel.address = tunnel.server.sockets[0].getsockname()[:2]
            _active[tunnel.address] = tunnel
            tunnel.job = asyncio.create_task(tunnel._run())
            return tunnel
        except BaseException:
            await tunnel.close()
            raise

    async def _close_io(self):
        address = getattr(self, "address", None)
        if _active.get(address) is self:
            _active.pop(address)
        await super()._close_io()


class TunnelResponseStream(httpx.AsyncByteStream):
    def __init__(self, stream, close):
        self.stream, self.close = stream, close

    async def __aiter__(self):
        try:
            async for data in self.stream:
                yield data
        except BaseException:
            await self.aclose()
            raise

    async def aclose(self):
        try:
            await self.stream.aclose()
        finally:
            await self.close()
