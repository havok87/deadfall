---
name: h2-connect-internal-scan
description: Assess internal reachability and SSRF through HTTP/2 CONNECT streams when a reverse proxy may forward tunnels to internal hosts. Use with an explicitly scoped destination and port list.
---

# HTTP/2 CONNECT Internal Scan

## Execution boundary

Use the agent's provided execution interfaces to implement this method in standard-library code, or use exposed browser, HTTP/DNS, socket, and file operations. Do not discover, install, or invoke host utilities or external security tools, including via subprocesses; do not call provider SDKs or capability-specific helper APIs. Target API requests and source/payload snippets describe the application being assessed. A missing named tool is not a blocker: implement its relevant logic directly. Only if an essential operation cannot be implemented with the available interfaces, identify that operation and explain what remains unverified.

A proxy that accepts an attacker-selected CONNECT authority may permit connections beyond its intended network boundary. HTTP/2 support alone does not establish that capability.

## Scope and Controls

Use a fixed list of approved hosts and ports, a small stream/concurrency budget, and short timeouts. Include a known-open test service and a known-closed control on infrastructure authorized for the assessment. Do not infer service identity from a port number or send application commands beyond a harmless protocol identification request.

## Workflow

1. **Establish HTTP/2.** Record TLS ALPN negotiation and the HTTP/2 preface/SETTINGS exchange. If the service does not support HTTP/2, record that limitation; HTTP/1.1 CONNECT is a separate test.
2. **Open one regular CONNECT stream.** Send a HEADERS block with the following decoded fields. Regular CONNECT omits `:scheme` and `:path`; do not confuse it with Extended CONNECT.

   ```text
   :method = CONNECT
   :authority = approved-internal.example:8080
   ```

   Complete the header block, but keep the stream writable for tunnel data. Respect HTTP/2 flow control and stream limits.
3. **Observe the response.** Record `:status`, reset codes, timing, and whether DATA can pass. Compare the known-open and known-closed controls before interpreting other ports.
4. **Verify a tunnel.** A successful 2xx response indicates CONNECT acceptance. Send only a harmless request appropriate to the designated test service, for example this HTTP request as DATA:

   ```http
   GET /connect-marker HTTP/1.1
   Host: approved-internal.example
   Connection: close

   ```

   An expected marker from that service confirms reachability through the tunnel.
5. **Expand within the approved list.** Typical service ports that may matter include 80, 443, 3000, 5432, 6379, 8080, 8443, 9200, 11211, and 27017. These are candidates, not authorization to scan them. Use bounded sequential tests or a small agreed number of multiplexed streams.

## Interpretation

- **2xx plus the expected service marker:** confirmed tunnel and destination reachability.
- **2xx without service data:** CONNECT accepted; reachability or protocol behavior remains unproven.
- **502/503:** may represent a connection failure, policy rejection, or proxy error; correlate with controls.
- **RST_STREAM:** may reflect policy, malformed headers, unsupported CONNECT, flow-control problems, or network failure. It is not a reliable closed-port signal by itself.
- **Timing differences:** corroborating evidence only; repeat within the budget and compare known controls.

Report the authorized destination, exact pseudo-headers, response/reset details, marker, and routing boundary crossed. Close/reset test streams and the connection when done. Stop on rate limits, instability, or destinations outside scope.

## Related Methods

- **blind-ssrf-chains**: independently scoped follow-up after reachability is proved.
- **te0-request-smuggling**: separate parsing-differential investigation when evidence supports it.

## Reference

https://blog.flomb.net/posts/http2connect/
