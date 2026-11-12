---
name: distributed-routing-testing
description: Compare DNS answers from approved regional vantage points to identify geographic routing, regional backends, and gaps in a single-location inventory.
---

# Distributed Routing Testing

## Execution boundary

Use the agent's provided execution interfaces to implement this method in standard-library code, or use exposed browser, HTTP/DNS, socket, and file operations. Do not discover, install, or invoke host utilities or external security tools, including via subprocesses; do not call provider SDKs or capability-specific helper APIs. Target API requests and source/payload snippets describe the application being assessed. A missing named tool is not a blocker: implement its relevant logic directly. Only if an essential operation cannot be implemented with the available interfaces, identify that operation and explain what remains unverified.

Geo-aware DNS and global server load balancing can return different A/AAAA records depending on the resolver's location. DNS vantage and HTTP egress are separate variables: a regional DNS answer does not establish that an HTTP request also originated in that region.

## When to Use

- A target redirects to regional portals, restricts geography, or exposes regional backend names.
- A single-location inventory appears incomplete.
- DNS, certificate, or response evidence suggests different regional infrastructure.

Use approved regional resolvers or existing network vantage points. Do not assume a provider API, discovery service, credential, cached resolver list, or deployment runtime exists. Private hostnames require a vantage authorized to resolve them.

## Verify the Vantage Points

For each resolver, establish its location and test known positive and negative names. Reject results from resolvers that rewrite failures, return advertising answers, or disagree with known control records. Record timeouts separately from empty answers.

Use more than one resolver in a region where practical. Anycast location, forwarding, caching, and EDNS client-subnet behavior can make a resolver's advertised location differ from the effective lookup origin.

## Resolve and Compare

1. Establish a local baseline for each in-scope hostname.
2. Query the same record types through each approved regional vantage within a comparable time window.
3. Preserve CNAME chains, terminal address sets, TTLs, negative responses, query time, and resolver identity.
4. Normalize answer order before comparing sets. Repeat after relevant cache lifetimes when apparent differences could be stale-cache artifacts.
5. Identify addresses observed only regionally and distinguish repeatable routing differences from intermittent failures.

## Interpret the Differences

- Confirm scope and ownership before probing a newly observed address.
- Different CDN edge addresses can be expected routing behavior. Compare network ownership, hostnames, certificates, and application identity before treating an address as a new origin.
- Use the intended hostname and TLS server name when testing an address directly.
- If HTTP access is also geo-restricted, apply `ip-rotation` with an approved regional route.
- Feed verified in-scope services into `initial-recon` for bounded application mapping and hypothesis selection.

Keep the query set and concurrency within the engagement limits. Remove stale resolver assumptions when switching engagements. No particular resolver provider, tool, or output schema is required.
