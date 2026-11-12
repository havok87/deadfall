---
name: ssrf-redirect-loop
description: Upgrade blind SSRF to visible using HTTP redirect loops and error differential analysis. Use when blind SSRF confirmed but response content not observable.
---

# SSRF Redirect Loop

## Execution boundary

Use the agent's provided execution interfaces to implement this method in standard-library code, or use exposed browser, HTTP/DNS, socket, and file operations. Do not discover, install, or invoke host utilities or external security tools, including via subprocesses; do not call provider SDKs or capability-specific helper APIs. Target API requests and source/payload snippets describe the application being assessed. A missing named tool is not a blocker: implement its relevant logic directly. Only if an essential operation cannot be implemented with the available interfaces, identify that operation and explain what remains unverified.

## Pattern
- Blind SSRF confirmed by a correlated server-side request; URL parameter acceptance alone is insufficient
- Server follows HTTP redirects (3xx) on fetched URLs
- Webhook/callback URL fields, PDF generators, image fetchers
- Need to prove impact beyond "blind" (e.g. reach metadata services)

## Probe

### 1. Confirm redirect following
Use an existing controlled endpoint with a short redirect chain and a non-redirecting control. Submit each URL through the target's normal request interface. Record correlated requests at each controlled hop, along with response timing, status, and error text. Do not provision a callback service or invoke an external framework.

**Checkpoint:** Hop observations establish redirect following. Timing alone is inconclusive; a fast failure may reflect a redirect limit or a blocked destination. Compare supported redirect statuses within a bounded request budget.

### 2. Differential analysis
Compare an allowed destination with an explicitly in-scope restricted destination reached through the controlled redirect. Keep the initial request and redirect structure constant. Record which hop was reached and whether the target exposes different errors or response data.

An arbitrary internal service cannot be inserted into a returning loop unless it itself redirects as required. Model the actual chain rather than assuming `A → internal service → B → A` is possible.

Differences in timeout, parsing error, or status are candidate signals, not reliable service fingerprints. Attribute the error to the correct hop and rule out DNS, TLS, redirect limits, and policy rejection. Claim visible data exposure only when returned bytes or a validated oracle actually reveal it.

## Indicators
- Correlated observations confirm the followed redirect hops; timing can support that evidence
- Different exception types for different internal targets
- Status code or error message changes when internal service responds differently

## Chain With
- ssti-error-based-detection (SSRF to internal template rendering service)

## Reference
https://slcyber.io/research-center/novel-ssrf-technique-involving-http-redirect-loops/
