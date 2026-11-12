---
name: http-desync-smuggling
description: Test HTTP request-boundary disagreements across intermediaries, including conflicting length signals, transfer encodings, method-specific framing, and HTTP/2 downgrades; validate effects on subsequent controlled requests.
---

# HTTP Request Smuggling

## Execution boundary

Use the agent's provided execution interfaces to implement this method in standard-library code, or use exposed browser, HTTP/DNS, socket, and file operations. Do not discover, install, or invoke host utilities or external security tools, including via subprocesses; do not call provider SDKs or capability-specific helper APIs. Target API requests and source/payload snippets describe the application being assessed. A missing named tool is not a blocker: implement its relevant logic directly. Only if an essential operation cannot be implemented with the available interfaces, identify that operation and explain what remains unverified.

Request smuggling occurs when intermediaries disagree about where a request ends. Preserve the exact serialized bytes: header spelling and order, duplicate fields, CRLFs, declared lengths, chunk sizes, and connection reuse are the experiment.

Construct probes with agent-exposed byte and socket operations. A request abstraction that normalizes duplicate headers or recomputes framing can erase the condition being tested. Inspect the bytes actually sent before interpreting a negative result.

## Prerequisites

- Evidence of more than one HTTP processing layer.
- A relevant persistent connection or downgrade path.
- A controlled follow-up request and a unique marker that distinguishes its response.
- A bounded test route where effects on shared connections can be attributed.

For CRLF-in-path response-queue effects use `response-queue-poisoning`; for transfer-encoding ignored by the backend use `te0-request-smuggling`.

## 1. Fingerprint Framing Behavior

Begin with ordinary requests. Then vary one framing feature at a time:

| Observation | Next hypothesis |
|---|---|
| Chunked bodies accepted or rejected | Whether chunk-based disagreement is applicable |
| Non-chunked Transfer-Encoding accepted | Whether one layer ignores or misinterprets the encoding |
| Conflicting Content-Length values accepted | First-value, last-value, or rejection differences |
| Bodies on ordinarily bodyless requests accepted | Method-specific body consumption |
| Cache metadata or repeatable cache hits | A possible persistence path requiring separate verification |
| Different server/error signatures | Evidence for distinct layers, requiring confirmation |

Acceptance is a lead, not proof of disagreement. Compare controls, response timing, connection closure, and effects on a subsequent request.

## 2. Select a Mechanism

| Family | Boundary disagreement to test |
|---|---|
| Multipart/byteranges | Multipart boundary treated as the end of the body instead of Content-Length |
| Content-Length whitespace | Leading space, space/tab before colon, leading tab, or folding handled differently |
| Duplicate Content-Length | Conflicting values interpreted in different order |
| Bodyless-method length | A layer discards a GET/HEAD/DELETE body that the next layer consumes |
| CONNECT length | CONNECT framing differs across a persistent intermediary path |
| Non-chunked Transfer-Encoding | One parser interprets an encoding as chunked while another ignores it |
| CL.TE | Frontend consumes Content-Length; backend consumes chunked framing |
| TE.CL | Frontend consumes chunks; backend consumes Content-Length |
| Duplicate Expect | Layers disagree about waiting for or forwarding the body |
| Obfuscated Transfer-Encoding | One parser recognizes the encoding while another falls back to length |
| HTTP/2 downgrade | Frame-delimited content becomes an ambiguous HTTP/1 request |

For each family:

1. Define the body bytes, including a distinctive follow-up request prefix where applicable.
2. Calculate how many bytes each hypothesized parser will consume.
3. Choose declared lengths or chunk terminators so the leftover bytes differ between those interpretations.
4. Recalculate lengths after every payload edit.
5. Compare with an unambiguous control having the same method, endpoint, and semantic body.

Useful transfer-encoding mutations include `xchunked`, whitespace before the colon, tab before the value, trailing NUL, and an embedded newline. These are deliberately malformed probes; compliant rejection is an expected control outcome.

### HTTP/2 Downgrades

Test whether the intermediary rejects or improperly translates:

- A `content-length` header that disagrees with the actual DATA-frame payload length.
- A prohibited connection-specific field such as `transfer-encoding`.
- CR/LF in a header value or invalid whitespace in a header name.

`content-length` is an ordinary HTTP/2 header, not a pseudo-header. These malformed fields are prohibited by the protocol; their carriage in binary frames does not make them valid. If a local framing implementation rejects them before transmission, distinguish that from a target rejection. Inspect raw frame construction when the test specifically requires malformed bytes.

See `h2-waf-bypass` when inspection differs between HTTP/1 and HTTP/2 framing.

## 3. Validate with Controlled Follow-Up Requests

1. Establish a baseline sample large enough to observe ordinary response variance and connection behavior.
2. Embed a unique in-scope canary path or marker in the ambiguous request.
3. Alternate the attack with clean requests under controlled connection reuse.
4. Repeat with unambiguous controls and fresh connections.
5. Confirm that the marker or intended request prefix changes a subsequent response in a way tied to the attack.

A changed attack response or delay alone is insufficient. Same-connection desynchronization and cross-client effects are distinct claims: demonstrate a separate controlled client/session before asserting another user's response is affected. If baseline responses are unstable, isolate the variation or leave the result unconfirmed.

## 4. Verify Impact

### Cache Poisoning

Identify cache behavior with unique test paths and repeated clean requests. Change one candidate header at a time to determine whether it affects the origin response and whether it participates in the cache key.

After a suspected poison:

1. Fetch the test route from a fresh controlled connection without the attack input.
2. Confirm the unique marker persists in that clean response.
3. Repeat over time and compare cache metadata to determine persistence.
4. Demonstrate the actual rendering or authorization consequence before assigning impact.

An unkeyed reflected header is only a primitive; it is not automatically stored XSS. Use `web-cache-deception-path` or `nextjs-cache-poisoning` for related cache behavior.

### Response or Request Mixing

In a controlled two-session test, a smuggled request can declare a body longer than the supplied bytes, potentially causing subsequent request bytes to be consumed as body content. If a response exposes the controlled second session's unique marker, determine which boundary and identity were crossed.

Record the exposed data category and whether the material grants usable access. Redact credentials and avoid inferring severity solely from the presence of a token-shaped value.

## Permutations

Change method, endpoint, header order, HTTP version, Expect handling, or proxy-local routing fields one at a time. Reuse a promising mutation only when its bytes and parser effect remain understood. Preserve a clean control for each combination.

## References

- HTTP/2 malformed messages and field validation: https://www.rfc-editor.org/rfc/rfc9113.html#section-8.1.1
- Kettle, “HTTP Desync Attacks” (2019).
- Kettle, “HTTP/2: The Sequel is Always Worse” (2021).
- Kettle, “Browser-Powered Desync Attacks” (2022).
