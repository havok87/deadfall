---
name: initial-recon
description: Establish measurable attack-surface coverage from a domain, wildcard, ASN, organization, IP list, or CIDR before selecting focused web tests.
---

# Initial Reconnaissance

## Execution boundary

Use the agent's provided execution interfaces to implement this method in standard-library code, or use exposed browser, HTTP/DNS, socket, and file operations. Do not discover, install, or invoke host utilities or external security tools, including via subprocesses; do not call provider SDKs or capability-specific helper APIs. Target API requests and source/payload snippets describe the application being assessed. A missing named tool is not a blocker: implement its relevant logic directly. Only if an essential operation cannot be implemented with the available interfaces, identify that operation and explain what remains unverified.

Establish a bounded breadth baseline before choosing deep tests. Keep this phase short for a single URL; expand it for wildcard, organization, ASN, IP-list, and CIDR scopes.

## Discovery Funnel

1. **Normalize scope.** Identify authorized domains, address ranges, exclusions, and time or request limits. Separate supplied assets from newly discovered candidates.
2. **Discover names.** For domain scope, collect candidate hostnames from supplied inventories, certificate names, DNS records, links, and application references. Resolve A, AAAA, and CNAME records; distinguish wildcard DNS answers from distinct hosts.
3. **Discover services.** For authorized IP ranges, test a bounded set of transport ports using connection attempts. Record successful connections, refusals, and timeouts separately. Inspect TLS certificates where a TLS service is present; certificate names are candidates, not automatic scope extensions.
4. **Identify web applications.** Send a baseline HTTP request to each responsive web service. Preserve the hostname and TLS server name when addressing an IP directly. Compare status, redirects, title, headers, and recognizable technology.
5. **Map reachable routes.** Follow in-scope links, forms, scripts, and documented API routes on responsive applications. Deduplicate equivalent URLs and avoid expanding query combinations without a reason.
6. **Select focused checks.** Choose vulnerability hypotheses from observed behavior and technology. Confirm a baseline and a specific expected differential before testing a hypothesis.

Implement the discovery operations through available DNS, transport, HTTP, and source-inspection primitives. Bound concurrency and request volume to the engagement limits.

## Coverage Accounting

After each phase, keep enough evidence to distinguish:

- Assets scheduled from assets completed.
- Ports attempted from responsive services.
- Successfully resolved names from failures and timeouts.
- Completed work from partial, failed, or deferred work.
- New candidates from confirmed in-scope assets.

Do not describe reconnaissance as comprehensive without these denominators. A timeout represents partial coverage unless the completed observations prove otherwise. Coverage accounting does not require a particular file, ledger, schema, or reporting API.

## Handoff

Rank responsive assets by identity/admin/API exposure, non-standard ports, unusual technology, and exploitable behavior. Select the strongest leads, perform a focused test, interpret its result, and revise the next hypothesis before expanding further.
