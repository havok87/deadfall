---
name: te0-request-smuggling
description: TE.0 request smuggling where front-end processes Transfer-Encoding chunked but back-end ignores it entirely. Use when reverse proxy + backend detected and standard CL.TE/TE.CL fails.
---

# TE.0 Request Smuggling

## Execution boundary

Use the agent's provided execution interfaces to implement this method in standard-library code, or use exposed browser, HTTP/DNS, socket, and file operations. Do not discover, install, or invoke host utilities or external security tools, including via subprocesses; do not call provider SDKs or capability-specific helper APIs. Target API requests and source/payload snippets describe the application being assessed. A missing named tool is not a blocker: implement its relevant logic directly. Only if an essential operation cannot be implemented with the available interfaces, identify that operation and explain what remains unverified.

## Pattern
- Reverse proxy + backend architecture (common in cloud deployments)
- Standard CL.TE and TE.CL smuggling attempts failed
- Backend ignores Transfer-Encoding header entirely (treats body as length 0)
- Front-end processes chunked encoding and forwards full body
- Any deployment where the observed front-end and back-end framing rules disagree

## Probe
```http
OPTIONS / HTTP/1.1
Host: target.com
Transfer-Encoding: chunked
Content-Length: 0

<hex byte length of the chunk below>
GET /admin HTTP/1.1
Host: target.com
X-Ignore: x

0

```
This is a framing sketch, not a ready-to-send request. Serialize actual CRLF bytes and calculate the chunk length from the exact data. The shown `Content-Length`/`Transfer-Encoding` combination may be rejected as malformed; confirm the behavior of both layers.

**Key details:**
- OPTIONS method specifically — GET/POST may be handled differently
- Front-end sees chunked body, forwards it. Backend sees CL:0, ignores body.
- A boundary shift is confirmed only when a controlled follow-up request receives the response attributable to the preceding test bytes.
- Vary the smuggled path to confirm: `/admin`, `/logout`, redirect to attacker domain.

## Indicators
- Next legitimate request returns response for smuggled path (response poisoning)
- Unexpected 3xx redirect to attacker-controlled domain
- Controlled test identities demonstrate an unintended response association
- Timing: second request arrives faster than expected (already queued)

## Chain With
- http-desync-smuggling (CL.TE/TE.CL and 9 other body-framing families, with direct protocol fingerprinting before probing TE.0)
- web-cache-deception-path (poison cache via smuggled request)

## Reference
https://www.bugcrowd.com/blog/unveiling-te-0-http-request-smuggling-discovering-a-critical-vulnerability-in-thousands-of-google-cloud-websites/
