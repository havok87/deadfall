---
name: response-queue-poisoning
description: Test CRLF request injection for response queue poisoning or request tunnelling through a reverse proxy. Use when an injected request line/header can reach a persistent upstream connection.
---

# CRLF-Powered Desynchronization

## Execution boundary

Use the agent's provided execution interfaces to implement this method in standard-library code, or use exposed browser, HTTP/DNS, socket, and file operations. Do not discover, install, or invoke host utilities or external security tools, including via subprocesses; do not call provider SDKs or capability-specific helper APIs. Target API requests and source/payload snippets describe the application being assessed. A missing named tool is not a blocker: implement its relevant logic directly. Only if an essential operation cannot be implemented with the available interfaces, identify that operation and explain what remains unverified.

A front end may forward one client request as multiple backend requests after decoding attacker-controlled path or header data. A shared backend connection can then misassociate responses; an unshared connection may still permit tunnelling past front-end routing checks.

Use an isolated upstream pool or a test window where all affected requests belong to controlled sessions. Queue poisoning can affect unrelated traffic; stop and restore connections if unexpected user data appears. Use unique nonexistent paths and synthetic headers, not real account responses or credentials.

## 1. Establish request-header injection

Compare a real header with a one-character misspelling, retaining the same encoded request structure:

```http
GET /%20HTTP%2F1.1%0D%0ARxnge%3A%20bytes=1-%0D%0AX%3A%20x HTTP/1.1
Host: target.example
```

```http
GET /%20HTTP%2F1.1%0D%0ARange%3A%20bytes=1-%0D%0AX%3A%20x HTTP/1.1
Host: target.example
```

If a vulnerable hop decodes the path into a request line, `%20HTTP%2F1.1` terminates the new line and `%0D%0A` introduces headers. Otherwise these are merely unusual paths. Confirm actual decoding and framing rather than assuming it.

| Header | Control | Candidate value | Possible distinguishing behavior |
|---|---|---|---|
| `Range` | `Rxnge` | `bytes=1-` | Partial content vs normal response |
| `If-Match` | `Ix-Match` | `"nonmatching-test-etag"` | Precondition failure |
| `Expect` | `Exqect` | `100-continue` | Interim 100 response or rejection |
| `Transfer-Encoding` | `Tzansfer-Encoding` | `chunked` | Framing behavior or rejection |
| `Host` | `Hxst` | `target.example` | Duplicate-host rejection |
| HTTP version | Valid version | `HTTP/13.37` | Version-specific rejection |

Expected codes vary by server. A differential is a lead; repeat it and compare a direct valid-header control. Use precise backend logs or a unique echo marker when available to attribute the effect to injected header parsing. A reflected string alone may just be URL reflection. Separate interim responses from final responses and record connection-close behavior.

## 2. Determine whether a second request is processed

Build the desired backend bytes first, with CRLF line endings and a complete request boundary:

```http
GET / HTTP/1.1
Host: target.example
Connection: keep-alive

GET /queue-canary-UNIQUE HTTP/1.1
Host: target.example
X-Test: marker

```

Encode the injected bytes for the actual vulnerable input and account for any suffix/headers appended by the front end. Do not copy a hard-coded length across payloads. Confirm that the backend receives two complete requests where the front end accounted for one. Compare a no-injection baseline and a deliberately incomplete boundary.

## 3. Response queue poisoning

On a controlled shared pool:

1. Session A submits the crafted request containing the unique canary path.
2. Session B submits an ordinary request for a distinguishable test resource.
3. Compare the expected and received response markers in both sessions.
4. If necessary, send one bounded follow-up from A to locate the displaced B response.

A response assigned to the wrong controlled request confirms queue misassociation. The exact ordering depends on connection selection and buffering. Failure to reproduce cross-session leakage does not prove that connections are never shared.

### Request-body absorption variant

Where a partial injected POST is accepted, its declared body length may consume the start of a later request. Construct the length from the exact synthetic bytes expected:

```text
POST /test-reflector HTTP/1.1\r\n
Host: target.example\r\n
Content-Type: application/x-www-form-urlencoded\r\n
Content-Length: COMPUTED_LENGTH\r\n
\r\n
data=
```

The notation above shows byte boundaries, not a literal request. Use only a dedicated reflector and synthetic `X-Canary` data from another controlled request. Confirm absorption by matching those bytes; do not collect live cookies or authorization headers. Body-size waits or timeouts alone do not prove capture.

## 4. Request tunnelling

If the second response is returned on the attacker's own request path, test whether a route rejected directly by the front end is reachable as the injected backend request. Use a harmless protected fixture and compare its direct denial with its tunnelled marker. Backend authentication may still reject the request even if a proxy ACL is bypassed.

Neither a particular proxy brand nor an upstream `keepalive` setting proves this vulnerability. The required facts are actual CRLF decoding, backend request acceptance, and a measurable routing or response-association failure.

## Boundaries, evidence, and cleanup

Inspect complete response framing: clients may discard surplus response bytes or close connections. Padding may change buffering in a particular stack but is not a reliable defense bypass. Report the client/proxy/backend behavior actually observed.

For candidate coverage, examine user-influenced paths, parameters, and forwarded headers for decoding before upstream serialization. Derive the header set from the application and proxy configuration. Retain raw requests, precise delimiters, backend observations, and the canary response sequence. Drain/reset test connections and remove reflector/canary state afterward; verify ordinary requests regain correct responses.

Related methods: `http-desync-smuggling` for body-length disagreements, `crlf-response-splitting` for response-header injection, `parser-differential-bypass` for decoding differences, and `web-cache-deception-path` if the wrong response is also stored.

## References

- https://portswigger.net/research/making-http-header-injection-critical-via-response-queue-poisoning
- https://turtlesec.io/blog/posts/crlf-powered-desync-attacks/
- https://github.com/turtlesec-software/crlf-desyncs
- https://portswigger.net/research/browser-powered-desync-attacks
