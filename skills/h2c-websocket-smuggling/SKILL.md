---
name: h2c-websocket-smuggling
description: Assess reverse-proxy ACL bypass through h2c upgrades or incorrectly validated WebSocket tunnels. Use when a proxy blocks backend paths but forwards upgrade requests or mishandles upgrade responses.
---

# H2C and WebSocket Smuggling

## Execution boundary

Use the agent's provided execution interfaces to implement this method in standard-library code, or use exposed browser, HTTP/DNS, socket, and file operations. Do not discover, install, or invoke host utilities or external security tools, including via subprocesses; do not call provider SDKs or capability-specific helper APIs. Target API requests and source/payload snippets describe the application being assessed. A missing named tool is not a blocker: implement its relevant logic directly. Only if an essential operation cannot be implemented with the available interfaces, identify that operation and explain what remains unverified.

A proxy that switches from per-request enforcement to opaque tunneling can expose backend routes that its HTTP ACL would otherwise block. Confirm the tunnel and the protected-route access separately; a 101 response alone does not prove a bypass.

Use a dedicated test connection, a protected synthetic marker endpoint, and a public control endpoint. Limit attempts and close the connection after each case. Avoid state-changing internal routes and interaction with unrelated users' requests.

## H2C Upgrade

First establish that a normal request to the approved marker route is denied through the proxy. Then submit an upgrade on an allowed path:

```http
GET / HTTP/1.1
Host: target.example
Upgrade: h2c
HTTP2-Settings: AAMAAABkAARAAAAAAAIAAAAA
Connection: Upgrade, HTTP2-Settings

```

The settings header is a base64url-encoded HTTP/2 SETTINGS payload. Preserve the hop-by-hop header relationship and a valid settings payload. Whether a proxy forwards this handshake depends on its version, configuration, and upstream protocol; product names do not establish vulnerability.

If the response is `101 Switching Protocols`:

1. Keep the same connection open. A new connection will not test the tunnel.
2. Send the HTTP/2 connection preface (`PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n`) and the required SETTINGS exchange.
3. The initial upgraded request maps to stream 1. Use a subsequent client-initiated stream, such as stream 3, for a new request.
4. Send a valid HPACK-encoded HEADERS block representing:

   ```text
   :method = GET
   :scheme = http
   :authority = backend authority expected by the approved test route
   :path = /protected-marker
   flags: END_HEADERS and END_STREAM
   ```

5. Compare its response with the direct-through-proxy denied request. Confirm the marker identifies the intended backend resource.

Do not assume a frontend path prefix remains a tunnel restriction. Once upgraded, independently verify which backend paths and authority values are accepted. Record the exact scope reached rather than claiming unrestricted access from one route.

## WebSocket Scenario 1: Rejected Handshake Still Tunnels

A proxy may treat a requested upgrade as a tunnel even when the backend rejects the handshake:

```http
GET /websocket HTTP/1.1
Host: target.example
Upgrade: websocket
Connection: Upgrade
Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==
Sec-WebSocket-Version: 999

```

A backend may answer `426 Upgrade Required`. An ordinary persistent HTTP connection after that response is not proof of tunneling. On the same connection, send a harmless HTTP request to `/protected-marker` and compare it to the normal denied control. Success requires evidence that the proxy stopped enforcing its per-request policy and that the backend parsed the follow-up as HTTP.

Do not send raw HTTP into a successfully established WebSocket and assume it will be parsed as HTTP; genuine WebSocket traffic uses WebSocket framing. The flaw here is incorrect protocol-state agreement after a failed or misleading handshake.

## WebSocket Scenario 2: Reflected 101 Through an Outbound Fetch

This requires an independently established, authorized outbound-fetch feature whose upstream status/headers can influence the downstream response:

1. Submit the documented health-check/fetch request with upgrade headers, pointing to a controlled response endpoint.
2. Have that endpoint provide a controlled `101 Switching Protocols` response.
3. Observe whether the application propagates it and the proxy changes state.
4. Test the same protected marker over the retained connection.

An SSRF callback returning 101 is insufficient if the application consumes or rewrites it. Capture the status/header propagation and the subsequent backend request. Restore any saved fetch URL and remove the controlled response after testing.

## Decision and Evidence

- No supported upgrade: record the limitation; ordinary request smuggling is a separate hypothesis.
- 101 without a working subsequent protocol exchange: upgrade observed, bypass unconfirmed.
- 426 with connection reuse: persistence observed, tunnel unconfirmed.
- Protected marker reached through the retained tunnel but denied normally: confirmed policy bypass.

Record request/response bytes, stream IDs or connection identity, protocol transition, backend marker, controls, and cleanup.

## Related Methods

- **blind-ssrf-chains**: independently authorized internal reachability testing.
- **403-bypass**: establish the proxy policy being bypassed.
- **h2-connect-internal-scan**: a separate CONNECT-based tunnel mechanism.

## References

- https://bishop.fox.com/blog/h2c-smuggling-request (original h2c research)
- https://blog.assetnote.io/2021/03/18/h2c-smuggling/ (upgrade behavior research)
- https://github.com/0ang3el/websocket-smuggle (reference labs; no dependency required)
