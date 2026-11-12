---
name: h2-waf-bypass
description: Assess WAF inspection gaps caused by HTTP/2 DATA timing, partial-body limits, Extended CONNECT translation, authorization middleware body forwarding, path normalization, and content-type parsing. Use when equivalent requests receive different inspection outcomes across protocols or proxy layers.
---

# HTTP/2 WAF Inspection Differentials

## Execution boundary

Use the agent's provided execution interfaces to implement this method in standard-library code, or use exposed browser, HTTP/DNS, socket, and file operations. Do not discover, install, or invoke host utilities or external security tools, including via subprocesses; do not call provider SDKs or capability-specific helper APIs. Target API requests and source/payload snippets describe the application being assessed. A missing named tool is not a blocker: implement its relevant logic directly. Only if an essential operation cannot be implemented with the available interfaces, identify that operation and explain what remains unverified.

HTTP/2 separates HEADERS and DATA. A gateway that makes an authorization decision before receiving the body, or inspects only part of it, may allow content that a backend subsequently processes. Buffering, limits, middleware order, and configuration determine the outcome; neither an in-process nor an external WAF is categorically vulnerable or immune.

Use an approved test endpoint with an inert marker blocked by the configured test rule and visibly processed by the backend when permitted. Set a small request, body-size, delay, and concurrency budget. Preserve equivalent requests across comparisons, keep test traffic isolated from other users, and remove test data afterward.

## 1. Identify the Processing Path

Inspect observed response headers, error bodies, TLS certificate details, protocol negotiation, and supplied configuration. These are clues, not unique fingerprints:

| Observation | Possible lead |
|---|---|
| `server: envoy`, `x-envoy-*` | Envoy or a gateway preserving its headers |
| `via` mentioning Caddy | Caddy somewhere in the path |
| `server: nginx` or `Apache` | Product or intentionally set header |
| `Request forbidden by administrative rules` | HAProxy-style rejection |
| Error mentioning `ext_authz` | External authorization filter |
| `TRAEFIK DEFAULT CERT` certificate subject | Default Traefik certificate configuration |
| `alt-svc: h3=` | HTTP/3 advertisement, not a unique product identifier |

Inspect a normal response and a unique nonexistent path. Record ALPN and actual protocol acceptance independently. Acceptance of an HTTP/2 preface after a different negotiated protocol is a configuration observation, not proof of a particular proxy.

Build a baseline matrix using one controlled path and equivalent body markers:

```http
POST /inspection-test HTTP/1.1
Host: target.example
Content-Type: application/x-www-form-urlencoded

marker=BLOCKED_TEST_MARKER
```

```http
POST /inspection-test HTTP/1.1
Host: target.example
Content-Type: application/json

{"marker":"BLOCKED_TEST_MARKER"}
```

Record path inspection, each content type, body buffering, partial-body limits, authorization decision timing, and which layer emitted a denial. A status matrix alone cannot establish WAF architecture.

## 2. Delayed DATA Frames

Compare HTTP/1.1, immediate HTTP/2 body delivery, and delayed HTTP/2 delivery with the same application request:

```text
Connection: complete HTTP/2 preface and SETTINGS exchange
Stream 1 HEADERS:
  :method = POST
  :scheme = https
  :authority = target.example
  :path = /inspection-test
  content-type = application/x-www-form-urlencoded
  content-length = exact byte length of body
  flags: END_HEADERS, without END_STREAM
Wait: a bounded test delay, initially a small interval such as 100 ms
Stream 1 DATA:
  marker=BLOCKED_TEST_MARKER
  flags: END_STREAM
```

If immediate delivery is blocked but delayed delivery reaches the same backend and processes the marker, investigate an early inspection decision. Repeat only enough to exclude a race or transient failure. Preserve framing validity, flow control, total body bytes, and headers; malformed framing or a different application route invalidates the comparison.

A successful status alone is insufficient. Capture the backend marker and, where available, evidence that inspection saw an empty/incomplete body. Increase delay only within the approved timeout budget.

## 3. Partial-Body Inspection

External authorization/WAF configurations may inspect the first N bytes and allow partial messages. There is no universal N or universal default.

1. Establish that a short body containing the marker is blocked.
2. Locate the configured or observed inspection boundary with bounded increments.
3. Keep the body valid for the backend parser while moving the marker before and after the boundary.
4. Confirm that the backend actually consumes the marker after N; distinguish truncation, outright body rejection, and bypass.

For JSON, valid padding can be a long string field followed by the marker field:

```python
import json

def padded_body(padding_length, maximum_length):
    body = json.dumps({"padding": "A" * padding_length,
                       "marker": "BLOCKED_TEST_MARKER"}).encode("utf-8")
    if len(body) > maximum_length:
        raise ValueError("body exceeds approved test budget")
    return body
```

This constructs bytes only. Set the test maximum before choosing a padding length. Do not increase indefinitely when a request is rejected.

## 4. Extended CONNECT Translation

Where the peer advertises support for Extended CONNECT, test the actual policy before and after HTTP/2-to-HTTP/1.1 translation:

```text
:method = CONNECT
:protocol = websocket
:scheme = https
:authority = target.example
:path = /approved-websocket-test
```

A translating gateway may produce an HTTP/1.1 WebSocket handshake shaped like:

```http
GET /approved-websocket-test HTTP/1.1
Host: target.example
Upgrade: websocket
Connection: Upgrade
```

The gateway must supply the remaining required handshake details. Translation is normal behavior, not a bypass by itself. Verify a policy intended to deny this route or operation is actually evaded, and compare ordinary GET, ordinary CONNECT, and Extended CONNECT. Record the method/route seen by each layer and close the tunnel after a harmless marker exchange.

## 5. Authorization Middleware Body Forwarding

Some ForwardAuth/external authorization configurations forward headers without the body; others can buffer and forward it. Inspect the deployed settings and compare identical marker requests over HTTP/1.1 and HTTP/2.

A gap affecting both protocols is a middleware inspection issue, not an HTTP/2-specific flaw. Show that the authorization layer was expected to enforce a body rule, did not see the relevant content, and allowed the backend to process it.

## 6. Path Normalization

Use a controlled blocked path such as `/restricted-marker`, then change only its representation:

```text
/restricted-marker
/%72estricted-marker
/restricted%2dmarker
/static/..%2frestricted-marker
/static/..%252frestricted-marker
```

Preserve the requested path bytes and record decoding at each layer when observable. A variant is a bypass only if it reaches the same protected backend resource under the same identity. Redirects, soft 404 pages, and different public resources do not establish success. Encoding may also be rejected, normalized before transmission, or decoded only once.

## 7. Content-Type Parsing

Compare the baseline form body and equivalent JSON body above. Determine which parser the WAF uses and which parser the backend uses. Both must interpret the tested marker for a meaningful comparison.

A JSON body is not intrinsically invisible to ModSecurity, Coraza, or another WAF. Missing parser configuration, rule coverage, or mismatched MIME handling can create the gap. Record the exact configuration when available and the body bytes when it is not.

## Evidence Matrix

| Variant | Protocol | Body/timing/path change | Inspection result | Backend marker | Control result |
|---|---|---|---|---|---|
| Baseline | [H1/H2] | none | [deny/allow] | [present/absent] | [result] |
| Candidate | [H1/H2] | [one change] | [deny/allow] | [present/absent] | [result] |

Report the demonstrated configuration and affected policy, not a universal product scorecard. Retain frame order, timing, content lengths, response provenance, and cleanup status. Do not infer sensitive file disclosure or code execution from a WAF marker bypass.

## Related Methods

- **403-bypass**: path/header policy differentials.
- **h2c-websocket-smuggling**: upgrade tunnels that bypass per-request enforcement.
- **h2-connect-internal-scan**: separately scoped destination reachability.
- **parser-differential-bypass** and **content-type-mime-diff**: backend/inspection parser disagreement.
- **blind-ssrf-chains**: follow-up only after an SSRF primitive is established.

## References

- [CTBB Lab: WAF Bypasses via HTTP/2 Framing](https://lab.ctbb.show/research/h2-WAF-Bypasses)
- [RFC 8441: Extended CONNECT](https://datatracker.ietf.org/doc/html/rfc8441)
- [RFC 9113: HTTP/2](https://datatracker.ietf.org/doc/html/rfc9113)
