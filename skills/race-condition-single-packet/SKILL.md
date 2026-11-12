---
name: race-condition-single-packet
description: Test check-then-act race conditions using synchronized HTTP requests and verified state invariants. Use for resource limits, one-use actions, balances, or multi-step state transitions.
---

# Race Conditions with Synchronized Requests

## Execution boundary

Use the agent's provided execution interfaces to implement this method in standard-library code, or use exposed browser, HTTP/DNS, socket, and file operations. Do not discover, install, or invoke host utilities or external security tools, including via subprocesses; do not call provider SDKs or capability-specific helper APIs. Target API requests and source/payload snippets describe the application being assessed. A missing named tool is not a blocker: implement its relevant logic directly. Only if an essential operation cannot be implemented with the available interfaces, identify that operation and explain what remains unverified.

## Find the invariant

Prioritize limits checked separately from their modification: resource counts, coupon redemption, balance deduction, votes, verification tokens, inventory, or paid seats. In source, trace a count/balance/exists check to the subsequent insert or update. Rails validations and shared limit concerns, Django queryset counts, and pre-save checks are candidates only when no effective transaction, lock, unique constraint, or atomic update protects the invariant.

Record the intended invariant, such as `resource_count <= limit` or `token_used_at changes once`. Use disposable records and a bounded request batch. Avoid real charges, outbound events, and third-party effects unless those exact effects are in scope.

## Establish sequential controls

1. Create the allowed state and confirm the next sequential operation fails.
2. Restore a known state just below the limit, or reset a test token.
3. Send a small synchronized batch with distinguishable request IDs and bodies.
4. Read durable state after processing settles.
5. Repeat the sequential rejection check and restore the fixture.

Success responses alone do not prove an invariant violation. Compare counts, ledgers, token state, and downstream jobs; duplicate responses may describe one committed action.

## Synchronize completion

### HTTP/2

Use an established connection that actually negotiated HTTP/2. Complete the protocol handshake and account for flow-control windows and stream limits. Prepare multiple streams so the server has most of each request but is still waiting for a final fragment required to process it. Release those final DATA fragments and `END_STREAM` flags together in a compact burst.

A conceptual schedule:

```text
stream 1: HEADERS + body except final byte       (no END_STREAM)
stream 3: HEADERS + body except final byte       (no END_STREAM)
stream 5: HEADERS + body except final byte       (no END_STREAM)
barrier:  release each final DATA byte + END_STREAM together
```

Ensure each declared content length matches the complete body. Some endpoints process headers or partial bodies early, so select a withheld fragment that actually gates the target operation. For requests without bodies, determine what completion signal the server waits for instead of assuming the same technique applies.

Buffering frames into one application write can reduce release skew, but TCP segmentation, TLS records, proxies, HTTP/2 scheduling, and server processing still affect arrival. Do not call a test “single packet” solely because one `send`/`sendall` occurred. When exact packet delivery matters, establish it through transport evidence; otherwise describe the observed synchronization accurately.

### HTTP/1.1 fallback

Prepare requests on separate persistent connections, hold the final required body byte, and release the final bytes together. Verify that connection, server, or session locks do not serialize processing. An ordinary parallel batch can expose a wide race window, but does not establish single-packet or last-byte delivery.

## Adapt without overclaiming

Vary only one factor at a time: batch size, endpoint, session, or release point. Reuse warmed connections when appropriate and compare against equally sized sequential controls. Stop at the agreed concurrency/attempt bound or once an invariant violation is proven.

Transaction conflicts, timeouts, or 500 responses are not evidence of a successful race and do not by themselves justify increasing concurrency. A negative result applies to the tested timing and state; it does not prove atomicity.

## Evidence and cleanup

Capture initial state, sequential denial, unique batch identifiers, release schedule, final committed state, and post-race sequential denial. Remove extra resources, revoke extra tokens, reset test balances/inventory, and check queued side effects. Report the missing atomicity boundary and a fix such as a database-enforced constraint or transactional update protecting the entire invariant.

## Reference

https://portswigger.net/research/smashing-the-state-machine
