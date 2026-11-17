"""Native streaming HTTP forwarding behind the recorder's regular listener.

Regular mitmproxy listeners tunnel all ``via`` connections. Select absolute-form
forwarding for plaintext targets while retaining CONNECT for TLS targets and
regular-mode client CONNECT interception. Keep this adapter covered by wire tests
when upgrading mitmproxy.
"""
from __future__ import annotations

import base64
from urllib.parse import unquote, urlsplit

from mitmproxy.connection import Server
from mitmproxy.proxy import events, tunnel
from mitmproxy.proxy.layers import tls
from mitmproxy.proxy.layers.http import HttpClient, HttpLayer, GetHttpConnectionCompleted
from mitmproxy.proxy.layers.http._hooks import HttpConnectUpstreamHook
from mitmproxy.proxy.layers.http._upstream_proxy import HttpUpstreamProxy


def authorization(proxy: str) -> str | None:
    parsed = urlsplit(proxy)
    if parsed.username is None:
        return None
    value = f"{unquote(parsed.username)}:{unquote(parsed.password or '')}"
    return "Basic " + base64.b64encode(value.encode()).decode()


class _AuthenticatedProxy(HttpUpstreamProxy):
    authorization: str | None = None

    def start_handshake(self):
        # This is the separate CONNECT request, never the tunneled origin flow.
        for command in super().start_handshake():
            if isinstance(command, HttpConnectUpstreamHook) and self.authorization:
                command.flow.request.headers["Proxy-Authorization"] = self.authorization
            yield command


class _ForwardingHttpLayer(HttpLayer):
    def __init__(self, context, mode):
        super().__init__(context, mode)
        self._routes = {}

    def get_connection(self, event, *, reuse=True):
        if not event.via:
            stream = self.command_sources[event]
            original = stream.flow.metadata.get("deadfall_original_url")
            if original and event.tls and event.address == self.context.server.address:
                # HTTPX's CONNECT TLS handshake uses the bridge's address.
                # Restore the approved logical hostname for origin TLS/SNI.
                self.context.server.sni = urlsplit(original).hostname
            yield from super().get_connection(event, reuse=reuse)
            return

        # Bind authentication to the request's selected route. A settings change
        # while connecting must not send another proxy's credentials here.
        stream = self.command_sources[event]
        proxy = stream.flow.metadata["deadfall_upstream"]
        if reuse:
            for conn in self.connections:
                if self._routes.get(conn) != proxy or not event.connection_spec_matches(conn):
                    continue
                if conn in self.waiting_for_establishment:
                    self.waiting_for_establishment[conn].append(event)
                    return
                if conn.connected and not (self.context.client.alpn == b"h2" and conn.alpn != b"h2"):
                    self.command_sources.pop(event)
                    yield from self.event_to_child(stream, GetHttpConnectionCompleted(event, (conn, None)))
                    return

        context = self.context.fork()
        context.server = Server(address=event.address, transport_protocol=event.transport_protocol)
        context.server.via = event.via
        stack = _AuthenticatedProxy.make(context, send_connect=event.tls)
        for item in stack:
            if isinstance(item, _AuthenticatedProxy):
                item.authorization = authorization(proxy)
        if event.tls:
            context.server.sni = event.address[0]
            stack /= tls.ServerTLSLayer(context)
        stack /= HttpClient(context)
        self._routes[context.server] = proxy
        self.connections[context.server] = stack[0]
        self.waiting_for_establishment[context.server].append(event)
        yield from self.event_to_child(stack[0], events.Start())


def install_forwarding_layer(nextlayer):
    """Use the next_layer extension point without changing global protocol classes."""
    def replace(selected):
        if type(selected) is HttpLayer:
            context = selected.context
            position = context.layers.index(selected)
            context.layers.remove(selected)
            replacement = _ForwardingHttpLayer(context, selected.mode)
            context.layers.remove(replacement)
            context.layers.insert(position, replacement)
            return replacement
        if isinstance(selected, tunnel.TunnelLayer):
            selected.child_layer = replace(selected.child_layer)
        return selected

    if nextlayer.layer:
        nextlayer.layer = replace(nextlayer.layer)
