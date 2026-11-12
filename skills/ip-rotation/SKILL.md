---
name: ip-rotation
description: Determine whether source-IP or geographic restrictions affect authorized web testing and compare requests through approved alternate egress paths while preserving request and session semantics.
---

# IP Rotation

## Execution boundary

Use the agent's provided execution interfaces to implement this method in standard-library code, or use exposed browser, HTTP/DNS, socket, and file operations. Do not discover, install, or invoke host utilities or external security tools, including via subprocesses; do not call provider SDKs or capability-specific helper APIs. Target API requests and source/payload snippets describe the application being assessed. A missing named tool is not a blocker: implement its relevant logic directly. Only if an essential operation cannot be implemented with the available interfaces, identify that operation and explain what remains unverified.

Use an alternate egress path only when the engagement permits it and the normal path is demonstrably blocked. A challenge or 403 can also result from authentication, request content, or session state; isolate the cause before changing routes.

## When to Use

- Repeated 429 responses, source-IP bans, or geographic restrictions prevent an authorized test.
- A controlled comparison needs requests from different regions or source addresses.
- Existing approved egress endpoints are available, or the user supplies an approved route.

Do not infer permission to purchase or provision proxy infrastructure. First determine whether an existing approved route can be selected through the exposed network interface. If no such route is available, state that a distinct approved egress path is unavailable and identify which comparisons remain unverified. Continue tests that do not require that path.

## Choose a Route by Required Behavior

| Requirement | Selection criterion |
|---|---|
| Authenticated testing | Cookies, authorization, request bodies, and redirects retain their meaning |
| Stable session | Egress can remain fixed for all requests in the session |
| Geographic comparison | Actual network egress is in the required region |
| Multiple targets | Routing is explicitly bound to each authorized destination |
| Exact transport/framing test | Intermediate routing preserves the bytes and protocol properties being tested |

## Controlled Comparison

1. Capture a baseline request and its blocking response on the original route.
2. Confirm the alternate route's egress identity using an approved observation endpoint or network evidence.
3. Repeat the same request with the same target hostname, TLS server name, credentials, headers, body, and timing. Change only the egress path.
4. Compare status, challenge content, application behavior, and rate-limit headers. A successful route change supports an IP-related explanation only when the other variables remain controlled.
5. Keep the route stable where session binding matters. Rotate again only when the test requires a new source address.
6. Restore the original route when finished and remove any temporary routing resources created for the engagement.

## Interpretation Limits

- Different IPs in the same hosting network may receive the same block.
- A route can modify headers, decompress content, cache responses, or alter TLS characteristics.
- Do not use a modifying route to conclude that a target has a CORS or raw-framing weakness.
- Respect the engagement's aggregate rate limits across all egress addresses.
- Separate evidence of a reachable application from evidence of an actual vulnerability.
