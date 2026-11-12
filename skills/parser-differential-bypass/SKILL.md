---
name: parser-differential-bypass
description: Test parsing disagreements between proxy, cache, WAF, and application layers that can bypass authentication, routing, or input validation.
---

# Parser Differential Bypass

## Execution boundary

Use the agent's provided execution interfaces to implement this method in standard-library code, or use exposed browser, HTTP/DNS, socket, and file operations. Do not discover, install, or invoke host utilities or external security tools, including via subprocesses; do not call provider SDKs or capability-specific helper APIs. Target API requests and source/payload snippets describe the application being assessed. A missing named tool is not a blocker: implement its relevant logic directly. Only if an essential operation cannot be implemented with the available interfaces, identify that operation and explain what remains unverified.

A boundary fails when one representation is authorized and another is executed. Determine the security-decision layer and the action layer, then vary one parsing feature at a time using controlled accounts and resources. Preserve the exact bytes; request normalization can erase the test.

## Duplicate JSON keys

```json
{"role":"user","role":"admin"}
```

Compare each single-key control with both duplicate-key orderings. Parsers may reject duplicates, retain one value, or expose multiple values; do not infer first/last behavior from a language name. Trace the actual decoder and any reserialization between layers. Confirmation requires the validator to accept one interpretation while the action uses a more privileged interpretation.

## Duplicate authorization or content-type headers

```http
Authorization: Bearer CONTROLLED_TOKEN_A
Authorization: Bearer CONTROLLED_TOKEN_B
```

```http
Content-Type: application/json
Content-Type: application/x-www-form-urlencoded
```

Test each header separately, both orderings, and the rejection case. These fields are not safely interchangeable with arbitrary comma-joined lists. Record whether each hop rejects, forwards, combines, or selects values. Use two controlled identities to prove whose permissions and data the application actually applies.

For content type, hold the body constant while changing declared type, then use a body valid under the intended parser. A different error response is only a parser clue; demonstrate a concrete validation boundary crossed.

## HTTP parameter pollution

```http
POST /transfer?amount=1 HTTP/1.1
Host: target.example
Content-Type: application/x-www-form-urlencoded

amount=2
```

This is a request fragment; include the exact body length in a transmitted request. Test duplicate values within the query, within the body, and across locations. Framework accessors may read query-only, body-only, first, last, merged, or array values. Use harmless fixture values and read the committed state rather than inferring behavior from a success status.

## Path parsing and repeated decoding

```text
/admin/./secret
/admin%2fsecret
/admin;jsessionid=x/../secret
/%252e%252e/admin
/api%252Finternal
/%25252e%25252e/secret
```

Record the raw path and the path seen after each proven decoding or normalization step. An encoding layer peels only where a component actually decodes. Compare a protected test route and an allowed control route; stop increasing depth when inputs are consistently rejected or no further decoder is present.

## Slash normalization and prefix boundaries

A string guard and filesystem/router normalization can disagree:

```text
Guard:      path.startsWith("/admin")
Candidate:  //admin
Later step: collapses repeated separators to /admin
```

Verify that the application receives the candidate as a path; URL construction may instead interpret leading `//` as an authority. Confirm the actual normalized target and root containment.

A second pattern is a prefix check without a segment boundary:

```text
Guard:      path.startsWith("/public")
Candidate:  /public_backup/config.txt
```

Test only controlled files. A valid rule usually needs an exact directory match or a separator boundary after the prefix; normalization must occur before that decision.

## Evidence

Record baseline, reversed ordering where relevant, raw bytes, each layer's interpretation, and the unauthorized result. Different status codes or generic parser errors alone do not prove a bypass. Restore fixture state after any state-changing probe.

## Reference

https://lab.ctbb.show/research/slacker-slash-bypassing-bun-security-middleware
