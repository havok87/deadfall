---
name: http-query-method
description: Exploit HTTP QUERY method (RFC 10008, June 2026) parser differentials -- WAF body inspection bypass, cache poisoning via body-ignorant caching, and request smuggling from body handling disagreements. Use when target has a CDN/cache/WAF layer and accepts or forwards unknown HTTP methods, or when testing for method-based parser differentials.
---

# HTTP QUERY Method Exploitation

## Execution boundary

Use the agent's provided execution interfaces to implement this method in standard-library code, or use exposed browser, HTTP/DNS, socket, and file operations. Do not discover, install, or invoke host utilities or external security tools, including via subprocesses; do not call provider SDKs or capability-specific helper APIs. Target API requests and source/payload snippets describe the application being assessed. A missing named tool is not a blocker: implement its relevant logic directly. Only if an essential operation cannot be implemented with the available interfaces, identify that operation and explain what remains unverified.

RFC 10008 (June 2026) defines QUERY as a safe, idempotent method whose request content describes the query. Content-Type is required. A cache storing QUERY responses must incorporate request content and related metadata into its key; equivalent content may be normalized as the specification allows.

Investigate differences in method routing, inspection, framing, and cache keys between the actual deployed layers. Unknown-method acceptance alone is not a vulnerability.

## When to Use

- Target sits behind a CDN, cache, or WAF (most do)
- WAF blocks injection payloads in POST bodies but you haven't tested QUERY
- Cache layer detected (Varnish, Squid, CloudFront, Fastly, Cloudflare, Akamai)
- Target accepts or forwards unrecognized HTTP methods (send an HTTP request through the agent-exposed interface with method `QUERY`)
- You've exhausted standard `parser-differential-bypass` and `h2-waf-bypass` techniques

## QUERY vs GET vs POST

| Property | GET | POST | QUERY |
|---|---|---|---|
| Safe / idempotent | Yes / Yes | No / No | Yes / Yes |
| Request content | No generally defined semantics | Resource-specific semantics; may be empty | Describes the query; Content-Type required |
| Cacheable | Subject to normal HTTP cache rules | Possible with explicit freshness and required metadata | Yes; cache key must account for query content and related metadata |
| CORS safelisted | Yes | Yes (simple) | No (triggers preflight) |

The critical difference: QUERY responses are cacheable but the cache key must include the body. Test whether each cache rejects QUERY, passes it without caching, or stores it with an appropriate key. Do not assume an unfamiliar method is cached.

## Attack Scenarios

### 1. WAF Body Inspection Bypass

WAFs apply method-specific inspection. Most inspect POST bodies for injection. If the WAF doesn't recognize QUERY, it may skip body inspection entirely or apply GET-tier rules (URL only).

Send the same bounded test body, content type, identity, and endpoint with `POST` and `QUERY` using HTTP requests through the agent-exposed interface. Compare inspection results and evidence that the same application handler processed each body.

A different status code can reflect routing or rejection. Establish that the QUERY body reached the relevant sink before claiming an inspection gap, and demonstrate any separate injection impact independently.

### 2. Cache Poisoning via Body-Ignorant Caching

If the cache treats QUERY like GET (keys on URL only, ignores body):

**Primary case (QUERY-to-QUERY, body ignored in cache key):**

1. Attacker sends `QUERY /search` with body `{"q":"<script>alert(1)</script>"}`
2. Backend processes the query, returns results containing the reflected payload
3. Cache stores response keyed on method + URL only (body ignored)
4. Victim sends `QUERY /search` with a different body -- receives the attacker's cached response

**Escalated case (method also ignored in cache key):**

If the cache ignores both body and method, the poisoned QUERY response is also served to `GET /search` requests -- affecting all users, not just QUERY senders.

Use two controlled QUERY requests to the same URL with distinguishable bodies, followed by a clean request. Keep cookies and authorization fixed for the first comparison, then verify isolation with a second controlled identity if needed. Separately test whether a GET request shares the entry.

Inspect cache metadata such as `Age`, `X-Cache`, or `CF-Cache-Status`, but establish which request produced the stored content and which control received it. Cache headers alone are insufficient proof.

### 3. Request Smuggling via Body Handling Disagreement

Compare how the front end and back end frame QUERY content. A layer ignoring content length while another consumes it can desynchronize a reused connection, but body omission or different errors alone do not prove this.

Construct request bytes with standard-library code and agent-exposed operations, accounting for actual byte lengths and line endings. Use controlled follow-up requests and verify a boundary shift as described in `http-desync-smuggling` and `te0-request-smuggling`. Only compare directly with an origin when that access is in scope.

### 4. Method Routing Confusion

Frameworks that don't recognize QUERY may route it to a catch-all handler with weaker authorization, or fall through to GET/POST handlers with different access controls.

Compare `QUERY` and `GET` requests through the agent-exposed HTTP interface to the same in-scope route, using the same controlled identity. For QUERY, include the content type and a benign body expected by the application. Record the selected handler and authorization outcome.

A 405 response and its `Allow` header describe method handling; they are not a finding by themselves.

## Deployment Checks

Inspect each layer's actual configuration and observations:

| Layer | Verify |
|---|---|
| Framework/router | Method acceptance, handler selection, body parsing, authorization |
| CDN/cache | Whether QUERY is stored; method, content, content type, and identity in cache selection |
| WAF | Whether the accepted content reaches the configured inspection rules |
| Reverse proxy/origin | Content forwarding, framing consistency, and connection reuse |

Prioritize observed disagreements rather than assuming support from a product name or release date.

## Testing Checklist

```
1. [ ] Does target accept QUERY? (send QUERY, check for non-405 response)
2. [ ] WAF bypass: send blocked POST payload via QUERY -- does it pass?
3. [ ] Cache behavior: send QUERY with body, check cache headers (Age, X-Cache)
4. [ ] Cache key: send two QUERY requests with different bodies to same URL -- same cached response?
5. [ ] Body stripping: send QUERY with body through CDN, verify origin receives body intact
6. [ ] Smuggling: compare QUERY body handling CDN vs direct-to-origin
7. [ ] Routing: does QUERY reach a different handler or authz context than GET/POST?
```

## Related Skills

- **parser-differential-bypass** -- general parser differential methodology
- **h2-waf-bypass** -- WAF bypass via HTTP/2 framing (complementary vector)
- **web-cache-deception-path** -- cache deception via path confusion (different primitive, same cache layer)
- **te0-request-smuggling** -- smuggling methodology applicable to QUERY body disagreements

## References

- [RFC 10008](https://www.rfc-editor.org/rfc/rfc10008.html) -- HTTP QUERY Method specification
- [Hive Security: HTTP QUERY Attack Surface](https://hivesecurity.gitlab.io/blog/http-query-method-rfc-10008-attack-surface/) -- WAF bypass, cache poisoning, smuggling analysis
- [WAFFLED: Parsing Discrepancies in WAFs](https://arxiv.org/html/2503.10846v4) -- general WAF parsing differential research
