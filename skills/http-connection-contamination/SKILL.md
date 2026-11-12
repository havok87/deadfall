---
name: http-connection-contamination
description: Assess cross-origin request misrouting caused by connection coalescing and connection-scoped backend routing. Use when multiple authorized hostnames share certificate coverage and proxy infrastructure, especially where routes should remain isolated per request.
---

# HTTP Connection Contamination

## Execution boundary

Use the agent's provided execution interfaces to implement this method in standard-library code, or use exposed browser, HTTP/DNS, socket, and file operations. Do not discover, install, or invoke host utilities or external security tools, including via subprocesses; do not call provider SDKs or capability-specific helper APIs. Target API requests and source/payload snippets describe the application being assessed. A missing named tool is not a blocker: implement its relevant logic directly. Only if an essential operation cannot be implemented with the available interfaces, identify that operation and explain what remains unverified.

Browsers can reuse an eligible HTTP/2 or HTTP/3 connection across origins. A proxy that retains routing chosen from one request instead of honoring each later request's authority may send a request for origin B to origin A's backend.

## Preconditions to Establish

- Both hostnames and their backends are in scope; one can return an identifiable synthetic marker.
- Certificate validation covers every tested origin. A wildcard is not required if a multi-SAN certificate covers both.
- The browser's coalescing rules permit reuse for the protocol and deployment being tested. Record DNS/address information, certificate coverage, browser version, connection metadata, and any relevant origin advertisements.
- The backends differ enough to identify misrouting without accessing sensitive data.

For HTTP/2, shared address and certificate coverage are common eligibility signals, not proof of reuse. HTTP/3 can have different eligibility conditions; do not infer cross-address coalescing from certificate coverage alone. Observe the actual connection.

## Test Sequence

1. Request marker resources on A and B over independent fresh connections. Record their distinct responses and intended routing.
2. In a controlled browser context, establish a connection to A and wait for it to be usable.
3. Request B in the same context and record whether it reuses the connection. Keep request authority and TLS connection identity distinct in the evidence.
4. Compare B's returned marker with the independent baseline. If it comes from A, repeat with the order reversed and with fresh connections.

An illustrative page sequence, using only approved marker resources:

```javascript
async function testCoalescing() {
  await fetch('https://a.example.com/routing-marker', {mode: 'no-cors', cache: 'no-store'});
  await fetch('https://b.example.com/routing-marker', {mode: 'no-cors', cache: 'no-store'});
}
```

These requests do not force coalescing, and `no-cors` responses are opaque to page JavaScript. Verify connection reuse and response/backend markers from network observations or controlled server records. Keep cache hits, redirects, service workers, and backend connection pooling separate from browser connection reuse.

## Impact Tests

| Demonstrated boundary | Follow-up with synthetic data |
|---|---|
| Sensitive origin routed to a less-trusted backend | Check whether the backend receives a test cookie/header intended for the sensitive origin |
| API request routed to frontend | Compare route authorization and returned content under the same identity |
| Tenant B request reaches tenant A backend | Use two approved tenants and unique object markers |
| Cache or gateway route changes | Compare fresh versus cached responses and preserve origin attribution |

Misrouting does not automatically imply XSS, credential theft, or CORS bypass. Prove each claimed consequence using test credentials and markers, and distinguish what JavaScript can read from what the wrong backend receives.

## Success and Cleanup

A finding requires the requested B authority, a reused connection initially established for A, a response or server record proving A's backend handled B, and a control showing B routes correctly independently. Close test connections, remove marker resources, restore any controlled host configuration, and invalidate test-only cache entries where applicable.

## Related Methods

- **web-cache-deception-path**: cache consequences of confirmed misrouting.
- **self-xss-escalation**: an existing script-execution context may trigger eligible requests.
- **oauth-flow-hijack**: only if an approved callback-routing test demonstrates the added consequence.

## Reference

https://portswigger.net/research/http-3-connection-contamination
