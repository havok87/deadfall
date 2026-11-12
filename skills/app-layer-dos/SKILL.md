---
name: app-layer-dos
description: Application-layer denial-of-service testing — ReDoS, decompression bombs (gzip request bodies), server processing delays, GraphQL amplification cross-reference, and stack trace exploitation for DoS intelligence. Use when probing for resource exhaustion, regex-heavy input validation, compressed request handling, or slow-processing endpoints.
---

# Application-Layer Denial of Service

## Execution boundary

Use the agent's provided execution interfaces to implement this method in standard-library code, or use exposed browser, HTTP/DNS, socket, and file operations. Do not discover, install, or invoke host utilities or external security tools, including via subprocesses; do not call provider SDKs or capability-specific helper APIs. Target API requests and source/payload snippets describe the application being assessed. A missing named tool is not a blocker: implement its relevant logic directly. Only if an essential operation cannot be implemented with the available interfaces, identify that operation and explain what remains unverified.

Systematic testing for application-layer resource exhaustion that bypasses infrastructure-level protections. These attacks consume CPU, memory, or thread pools through legitimate-looking requests — no volumetric flood required.

## When to Use

- Target accepts user-controlled input fed to regex validation (search, email, URL fields)
- Target accepts `Content-Encoding: gzip` on request bodies
- Target has endpoints with observable processing delays (file parsing, report generation, PDF export, image processing)
- Stack traces or verbose errors leak framework/library versions useful for targeting known DoS vectors
- GraphQL surface exists (cross-reference with `graphql-pentest` skill for batching/alias/fragment DoS)

Establish the authorized test environment, a maximum input size, a maximum request duration, and a recovery check before increasing cost. Use sequential requests and stop at the first significant degradation, timeout, or error spike. Confirm the normal control recovers. Concurrency and deliberate outage testing require a separate load-test scope.

## Phase 1: ReDoS (Regular Expression Denial of Service)

### Concept

Backtracking regex engines (PCRE, Python `re`, Ruby, Java `java.util.regex`, JavaScript RegExp) exhibit exponential time on crafted input when patterns contain nested quantifiers or overlapping alternations. The cost depends on the exact pattern, engine, flags, and input; even short inputs can become expensive.

### Identify Regex Sinks

Look for input fields that perform pattern validation:

- Email fields (common regex: `^([a-zA-Z0-9_.+-]+@[a-zA-Z0-9-]+\.[a-zA-Z0-9-.]+)$`)
- URL/URI validators
- Search with wildcard or regex support
- Username/password complexity checks
- File upload name validation
- Custom input formats (phone, postal code, ID numbers)
- API parameters documented as accepting "patterns" or "regex"

### Probe Technique

Craft input that forces catastrophic backtracking. The general pattern is a long string of characters that match an ambiguous quantifier, followed by a character that forces backtrack:

```http
POST /api/validate HTTP/1.1
Host: target.example
Content-Type: application/json

{"email":"aaaaaaaa!"}
```

For the pattern `^([a-zA-Z0-9_.+-]+)+@`, compare a valid email, an ordinary invalid email, and `a` repeated N times followed by `!`. Start with a small N and add a few characters at a time; use the actual encoded body's byte length for framing.

### Common Evil Patterns by Sink

| Sink | Likely Regex Pattern | Evil Input |
|------|---------------------|------------|
| Email | `([a-z]+)+@` | `aaaaaaaaaaaaaaaaaaaaaaaaaaa!` |
| URL | `(https?://[^\s]+)+` | `http://` + `a` × 30 + `\x01` |
| Search | `(.*a){n}` | `a` × 25 + `b` |
| Filename | `([a-zA-Z0-9._-]+)+\.` | `a.a.a.a.a.a.a.a.a.a.a.a.a.a!` |

### Escalation

1. **Baseline first:** Send normal valid input, record response time (3 samples).
2. **Incremental growth:** Start with a short input and increase gradually. A repeatable superlinear curve is a lead; confirm the responsible regex or matching operation when source or profiling is available.
3. **Thread exhaustion:** If the server uses a synchronous worker pool, concurrent ReDoS requests can exhaust all workers. Do NOT test this in production without explicit authorization — a single slow request is sufficient proof.

### Evidence

Record at least three low-cost baseline samples. Interleave each crafted request with the valid and ordinary-invalid controls. Keep a table of input length, pattern/engine if known, status, elapsed time, and server CPU if available. A repeated superlinear trend supports a complexity issue; network timing alone does not identify regex backtracking.

## Phase 2: Decompression Bombs (Gzip Request Bodies)

### Concept

Many web frameworks transparently decompress `Content-Encoding: gzip` request bodies. Highly compressible input can have a large expansion ratio. Unbounded decompression can exhaust memory, CPU, or disk even when the compressed request satisfies the wire-size limit.

### Step 1: Check Gzip Support

Use the standard library to construct a benign compressed body:

```python
import gzip
normal_body = b'{"query":"test"}'
normal_gzip = gzip.compress(normal_body, mtime=0)
```

Send `normal_gzip` as the request bytes to the normal endpoint with `Content-Type: application/json`, `Content-Encoding: gzip`, and `Content-Length` equal to `len(normal_gzip)`. Compare application-level results with the uncompressed request and an intentionally invalid gzip body.

- A valid application result matching the uncompressed body supports decompression acceptance.
- A decompression error supports recognition of the encoding, not successful processing.
- `415` or a documented encoding rejection means this vector is unavailable on that route.

### Step 2: Craft Graduated Payloads

Do NOT send a multi-GB bomb. Start small and measure server behavior:

```python
import gzip
import json

# Byte construction only; choose each size within the agreed test limit.
expanded_size = 64 * 1024
plain = json.dumps({"data": "A" * expanded_size}, separators=(",", ":")).encode()
compressed = gzip.compress(plain, mtime=0)
sizes = {"wire_bytes": len(compressed), "expanded_bytes": len(plain)}
```

Use the same gzip request framing as the benign control. Start at 64 KiB expanded or a lower application-specific bound; advance to 256 KiB and 1 MiB only if prior steps stay within the agreed resource budget. Compare with an equally sized uncompressed request to isolate decompression overhead from normal parsing cost.

### What to Watch For

| Response | Meaning |
|----------|---------|
| `200` after long delay | Compare controls and resource data; delay alone is not proof of exhaustion |
| `413` Payload Too Large | A limit was enforced; identify whether it applies before or during expansion |
| `400` or connection reset | Could be rejection, timeout, or crash; require logs or recovery evidence |
| `200` instant response | Could be efficient processing, ignored input, or a cap; verify body handling |

### Nested Gzip (Recursive Bomb)

Some frameworks recursively decompress. A gzip-within-gzip amplifies further:

```python
import gzip
inner = gzip.compress(b"A" * (64 * 1024), mtime=0)
outer = gzip.compress(inner, mtime=0)
```

A nested byte stream is not proof of recursive processing. Confirm the application's supported content-encoding chain or archive recursion with a benign two-layer fixture first. Record the layer count and expanded size at every layer; stop increasing either when limits are enforced or resource cost rises significantly.

### Evidence

Document the compression ratio and server behavior:
- Compressed size sent (bytes on wire)
- Decompressed size (expected)
- Server response time vs baseline
- HTTP status code and any error messages
- Memory/CPU impact if observable (e.g., subsequent requests slow down)

## Phase 3: Timeouts and Server Processing Delays

### Concept

Endpoints that perform expensive server-side operations (PDF generation, image processing, report compilation, data export, search queries, file parsing) can be abused by triggering maximum-cost operations that tie up worker threads.

### Identify Slow Endpoints

During reconnaissance, flag endpoints with observable latency:

For each discovered endpoint, record a normal successful request and its elapsed time. Candidate paths such as `/api/report`, `/api/export`, `/api/search`, `/api/convert`, and `/api/analyze` are relevant only when they exist in the application. Compare the same endpoint, identity, and cache state as input cost increases.

Look for:
- **Report/export generators** — PDF, CSV, Excel exports with large data ranges
- **Search endpoints** — especially with wildcard, regex, or full-text search support
- **File processors** — image resize, document conversion, archive extraction
- **Aggregation queries** — analytics dashboards, statistics endpoints
- **Webhook/callback endpoints** — that fetch attacker-controlled URLs (tie up thread waiting on slow response)

### Amplification Techniques

**Large range parameters:**
```http
GET /api/report?from=2026-01-01&to=2026-01-07 HTTP/1.1
Host: target.example

```

Compare one-day and seven-day ranges in a test dataset, then grow only within the approved range. Do not begin with the largest representable dates.

**Expensive search queries:**
```http
POST /api/search HTTP/1.1
Host: target.example
Content-Type: application/json

{"query":".*","limit":100}
```

Compare with a selective query at the same result limit. Determine whether the input is actually interpreted as regex and whether the extra cost is scanning, matching, or result serialization.

**Slow-response webhook (if target fetches attacker URL):**
Use an already-authorized controlled response endpoint. Compare an immediate, correctly framed response with the same body delayed by a short agreed interval, then a bounded drip response that finishes or closes at the agreed deadline. Keep the total body size constant and send only one target request at a time.

```http
GET /api/webhook?url=https%3A%2F%2Fcontrolled.example%2Fslow%3Fcase%3Dtest-1 HTTP/1.1
Host: target.example

```

Observe whether the target releases its worker on timeout or cancellation, and whether retries multiply outbound requests. Remove the delayed-response behavior and any test webhook registration afterward.

### Evidence

Compare processing time for minimal vs maximal input on the same endpoint:
- Baseline: minimal parameters → X ms
- Amplified: maximum parameters → Y ms
- Multiplier: Y/X = amplification factor
- Record worker occupancy or resource impact where available; do not infer concurrent capacity from one request

## Phase 4: Stack Trace Exploitation for DoS Intelligence

### Concept

Verbose error responses and stack traces are not just information disclosure — they are a roadmap to DoS vectors. Framework versions, library names, regex engines, parser implementations, and thread pool configurations revealed in stack traces inform targeted resource exhaustion.

### Trigger Error Responses

Change one input at a time in otherwise-valid requests:

| Probe | Example |
|-------|---------|
| Type mismatch | `/api/users/null`, `/api/users/undefined`, `/api/users/NaN` |
| Unexpected JSON shape | `{"id":[1,2,3]}` where a scalar is expected |
| Bounded oversized value | `{"field":"A...A"}` just above the documented field limit |
| Body/type disagreement | JSON body `{"json":true}` with `Content-Type: application/xml` |
| Encoded null in path | `/api/endpoint%00.json` |

Preserve the response and context without repeatedly provoking the same exception.

### What to Extract

| Stack Trace Element | DoS Intelligence |
|---------------------|-----------------|
| `java.util.regex.Pattern` | Java regex engine — test ReDoS with `(a+)+` patterns |
| `re.match` / `re.compile` (Python) | Python `re` uses backtracking — ReDoS viable |
| `Nokogiri::XML` / `lxml.etree` | XML parser — test XXE billion-laughs entity expansion |
| `PIL` / `Pillow` / `ImageMagick` | Image processor — test pixel-flood (small file, huge dimensions) |
| `json.loads` with deep nesting error | JSON parser — test deeply nested `{{{...}}}` for stack overflow |
| `Thread pool exhausted` / `Worker timeout` | Investigate worker occupancy, cancellation, and queue limits |
| Framework version (e.g., `Spring 5.3.x`, `Express 4.x`) | Search CVE databases for known DoS in that version |
| `java.lang.OutOfMemoryError` | Stop escalation and verify recovery; inspect allocation evidence |
| `RecursionError` (Python) | Investigate actual recursion limits and error handling |

### Workflow

1. Trigger errors to extract framework/library intelligence
2. Map extracted info to specific DoS techniques (ReDoS engine, parser type, thread pool model)
3. Craft targeted payloads informed by the specific implementation
4. This is strictly reconnaissance — the intelligence feeds Phases 1-3 and the `graphql-pentest` skill

## Phase 5: Cross-Protocol Amplification

### XML Entity Expansion (Billion Laughs)

If the target accepts XML input (SOAP, RSS, SVG upload, SAML, config import):

```xml
<?xml version="1.0"?>
<!DOCTYPE sample [
  <!ENTITY item "test">
  <!ENTITY group "&item;&item;&item;&item;">
  <!ENTITY collection "&group;&group;&group;&group;">
]>
<root>&collection;</root>
```

Use this 64-byte expanded text as the body of the normal XML request with `Content-Type: application/xml`. First compare with literal text and with a single internal entity. Only increase depth or fan-out after proving expansion and agreeing on a strict expanded-size limit. Internal entity amplification is distinct from external-entity fetching.

A successful bounded entity expansion establishes parser behavior, not denial of service. Confirm missing limits or disproportionate resource use without scaling to an outage.

### JSON Parser Abuse

Deeply nested JSON can cause stack overflow or excessive memory allocation:

```python
# Construct a small valid nested JSON body; no network operation.
depth = 20
payload = ('{"a":' * depth + '1' + '}' * depth).encode()
```

Send using the endpoint's normal JSON request shape, increasing depth only within the agreed limit. Compare with a flat JSON body of similar byte size to distinguish nesting cost from body-size cost.

### Hash Collision DoS (HashDoS)

Some hash-table implementations degrade toward quadratic insertion cost when many attacker-controlled keys collide. Vulnerability depends on the actual implementation and mitigations, not a framework version label alone:

Identify the exact hash function, randomization, collision handling, and parser limits before constructing a collision family. For example, Java's polynomial string hash gives `"Aa"` and `"BB"` equal hashes; equal-length concatenations form candidate colliding keys for that function. This does not imply a particular map implementation is vulnerable.

```python
import itertools
import json
# Small candidate family only; valid for the identified hash function, not all runtimes.
keys = ["".join(parts) for parts in itertools.product(("Aa", "BB"), repeat=4)]
payload = json.dumps(dict.fromkeys(keys, "v"), separators=(",", ":")).encode()
```

Compare colliding keys with the same number and byte length of noncolliding keys. Ordinary sequential keys are not a collision test. Attribute an observed slowdown only after verifying collisions and excluding result-size or parsing overhead.

## Rules

- **Baseline first, always.** Every DoS claim requires a timing comparison: normal input vs crafted input on the same endpoint. No baseline = no finding.
- **Graduated payloads.** Start below the agreed budget; even short regex inputs can be expensive. Increase incrementally. The goal is to prove the vulnerability exists, not to crash the target.
- **Single request proof.** If a single crafted request causes measurable resource exhaustion, that is the finding. Do NOT send concurrent requests to amplify impact unless explicitly authorized for load testing.
- **Complexity evidence.** Regex DoS can be polynomial or exponential. Use multiple input sizes and interleaved controls; a single timing ratio cannot prove either the growth class or the root cause.
- **Stack traces are intelligence, not findings.** Verbose errors are gadgets that inform DoS targeting. Report them as information disclosure only if they leak sensitive data (credentials, internal IPs, secrets). Framework version disclosure alone is informational, not a vulnerability.
- **Cross-reference GraphQL.** For GraphQL DoS (batching, alias amplification, circular fragments, deep nesting), use the `graphql-pentest` skill — it has the full methodology. This skill covers the app-layer DoS patterns that apply broadly, not GraphQL-specific vectors.
- **Decompression bombs need gzip acceptance proof.** Always confirm the target decompresses `Content-Encoding: gzip` with a benign payload before sending any bomb. If gzip is not decompressed, skip this vector entirely.

## Chain With

- **graphql-pentest** — GraphQL-specific DoS vectors (batching amplification, alias amplification, circular fragment crashes, deep nesting)
- **race-condition-single-packet** — combine slow processing with race conditions to amplify thread pool exhaustion
- **h2-waf-bypass** — if WAF blocks oversized or malformed payloads, escalate via HTTP/2 framing tricks
- **blind-ssrf-chains** — slow-response webhook abuse (Phase 3) overlaps with SSRF testing when target fetches attacker URLs

## Reference

- [CWE-1333: Inefficient Regular Expression Complexity (ReDoS)](https://cwe.mitre.org/data/definitions/1333.html)
- [CWE-409: Improper Handling of Highly Compressed Data (Decompression Bomb)](https://cwe.mitre.org/data/definitions/409.html)
- [CWE-400: Uncontrolled Resource Consumption](https://cwe.mitre.org/data/definitions/400.html)
- [CWE-776: Improper Restriction of Recursive Entity References (Billion Laughs)](https://cwe.mitre.org/data/definitions/776.html)
- [OWASP: Denial of Service Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Denial_of_Service_Cheat_Sheet.html)
- [James Davis et al. — "The Impact of Regular Expression Denial of Service in Practice"](https://doi.org/10.1145/3236024.3236027)
