---
name: nextjs-cache-poisoning
description: Test Next.js internal cache poisoning through routing headers, data endpoints, and stale revalidation. Use when a Next.js response may be stored under a cache key shared with ordinary requests.
---

# Next.js Cache Poisoning

## Execution boundary

Use the agent's provided execution interfaces to implement this method in standard-library code, or use exposed browser, HTTP/DNS, socket, and file operations. Do not discover, install, or invoke host utilities or external security tools, including via subprocesses; do not call provider SDKs or capability-specific helper APIs. Target API requests and source/payload snippets describe the application being assessed. A missing named tool is not a blocker: implement its relevant logic directly. Only if an essential operation cannot be implemented with the available interfaces, identify that operation and explain what remains unverified.

## Establish the cache boundary

Use an authorized test route and unique, harmless marker. Record a normal response and its cache headers, content type, body, and authentication context:

```http
GET /target-page HTTP/1.1
Host: target.example
```

Inspect `x-nextjs-cache` (`HIT`, `STALE`, `MISS`), `x-nextjs-stale`, `__nextjs_original-cache-control`, `x-now-route`, `Age`, and `Cache-Control`. `s-maxage` or `stale-while-revalidate` indicates a candidate policy, not proof of shared storage. Missing framework headers does not exclude a cache; `private` or `no-store` is a negative control whose enforcement must be observed.

## Probe routing and representation differences

Compare the baseline with the same request carrying:

```http
GET /target-page HTTP/1.1
Host: target.example
x-now-route-matches: 1
```

Where the application exposes a Pages Router data endpoint, use its actual build ID and route:

```http
GET /_next/data/BUILD_ID/target-page.json HTTP/1.1
Host: target.example
x-now-route-matches: 1
```

Observe whether the header changes cacheability, routing, or HTML/JSON representation. The header is a candidate input; support and effects depend on the deployed Next.js version and hosting path. A data endpoint need not exist on every Next.js application.

If an authorized input can introduce a marker, use it to identify the resulting representation. Then request the ordinary URL without the unusual header, first in the original session and then in a separate controlled session. Keep the cache key identical; changing the query string may select a different entry.

## Confirm and clean up

Confirmation requires the altered response to persist and be served to a clean request in another controlled context. A `HIT` header alone, a one-request reflection, or a session-local result is insufficient. Correlate body markers, content type, `Age`, and hit/miss transitions. Compare a clean route or fresh test key to exclude default origin behavior.

If stale revalidation is relevant, observe one bounded expiry/revalidation cycle to determine whether the entry survives or is replaced. Stop once cross-context impact is demonstrated; purge the test entry or restore the route and verify the clean response. Record the cache layer and lifetime established by evidence.

## Related method

Path delimiter confusion can cause a cache and origin to select different resources; see `web-cache-deception-path` when that discrepancy is present.

## Reference

https://zhero-web-sec.github.io/research-and-things/nextjs-cache-and-chains-the-stale-elixir
