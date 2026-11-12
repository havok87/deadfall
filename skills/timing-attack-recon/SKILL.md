---
name: timing-attack-recon
description: Discover hidden parameters, headers, and scoped SSRFs via server-side timing differentials. Use when traditional fuzzing returns uniform responses but you suspect hidden backend logic or internal proxy routing.
---

# Timing Attack Recon

## Execution boundary

Use the agent's provided execution interfaces to implement this method in standard-library code, or use exposed browser, HTTP/DNS, socket, and file operations. Do not discover, install, or invoke host utilities or external security tools, including via subprocesses; do not call provider SDKs or capability-specific helper APIs. Target API requests and source/payload snippets describe the application being assessed. A missing named tool is not a blocker: implement its relevant logic directly. Only if an essential operation cannot be implemented with the available interfaces, identify that operation and explain what remains unverified.

Use repeated timing comparisons to identify hidden parameters, headers, or server-side routing behavior when response bodies are uniform. Timing identifies candidates; it does not by itself prove internal access, a specific operation, or a vulnerability.

## Establish Controls

1. Fix the endpoint, identity, request content, connection policy, and response-completion measurement.
2. Collect repeated baseline and candidate requests in randomized or interleaved order using agent-exposed HTTP/socket operations and a monotonic clock.
3. Retain individual timings, status codes, response lengths, and connection/cache observations. Compare distributions and paired differences rather than a single elapsed time.
4. Set a bounded sample budget. Repeat promising candidates with independent controls and account for multiple comparisons, warmup, rate limits, cache state, and failures.

A value two standard deviations above a baseline is a screening signal at most. Skewed latency distributions, zero estimated variance, and repeated candidate searches can make that threshold misleading.

## Reduce Arrival-Time Differences

With a suitable agent-exposed byte-stream interface, compare HTTP/2 multiplexed requests or HTTP/1.1 requests whose final bytes are released together. Follow **race-condition-single-packet** for synchronization reasoning.

A single application write does not guarantee one TCP packet or simultaneous server processing. TLS framing, congestion control, buffering, HTTP/2 flow control, and server scheduling still affect timing. If the interface cannot control framing or scheduling, state the limitation and use ordinary repeated comparisons.

## Hidden Parameter Discovery

Inspect observed routes and request consumers for plausible parameters such as `debug`, `admin`, `internal`, `test`, `verbose`, `trace`, `log`, `callback`, `url`, `redirect`, and `next`.

Vary one parameter at a time through the agent-exposed request interface. Include an unrelated parameter as a negative control. A reproducible timing difference warrants source or behavioral investigation even when the body is unchanged; it does not establish what the parameter does.

## Hidden Header Discovery

Apply the same comparison to relevant headers:

- Client identity/routing: `X-Forwarded-For`, `X-Real-IP`, `X-Original-URL`, `X-Rewrite-URL`.
- Debug or privileged behavior: `X-Debug`, `X-Debug-Token`, `X-Admin`, `X-Internal`.
- Forwarded origin: `X-Forwarded-Host`, `X-Forwarded-Proto`, `X-Forwarded-Scheme`.

Keep the tested identity and resource constant. Corroborate any apparent routing or authorization change using the response or controlled server observations.

## Scoped SSRF Candidates

For an existing suspected proxy/fetch endpoint, compare known controlled reachable, rejected, and unavailable destinations. A faster result for a private address can be an immediate policy rejection rather than successful access.

Once server-side fetching is independently established, restrict destination comparisons to the supplied scope. Use existing DNS, inventory, and request evidence to choose candidates; perform any needed bounded connection checks with standard-library code and agent-exposed operations. Do not invoke a scanner or expand to an unspecified private-address range.

Distinguish DNS resolution, connection establishment, TLS negotiation, application response, and error conversion where evidence allows. If these cannot be separated, retain the timing observation without assigning a service identity.

## Decision Logic

1. Establish repeatable baseline and negative controls.
2. Compare candidate parameters and headers individually.
3. Recheck reproducible differences with interleaved controls.
4. Investigate the responsible code path or correlate controlled destination observations.
5. Confirm any security impact separately from the timing signal.
6. If no repeatable difference appears within the budget, record the tested coverage and limitations.

## Chain With

- **blind-ssrf-chains** — validate a server-side request and its reachable boundary.
- **403-bypass** — investigate authorization effects of routing headers.
- **race-condition-single-packet** — synchronization constraints and measurements.

## Reference

- https://portswigger.net/research/listen-to-the-whispers-web-timing-attacks-that-actually-work
