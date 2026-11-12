---
name: content-type-mime-diff
description: Test Content-Type parsing differences between browser MIME extraction and server-side validation. Use when an application validates a parsed MIME type but reflects the original header value, potentially causing a different browser interpretation.
---

# Content-Type MIME Parser Differential -> XSS

## Execution boundary

Use the agent's provided execution interfaces to implement this method in standard-library code, or use exposed browser, HTTP/DNS, socket, and file operations. Do not discover, install, or invoke host utilities or external security tools, including via subprocesses; do not call provider SDKs or capability-specific helper APIs. Target API requests and source/payload snippets describe the application being assessed. A missing named tool is not a blocker: implement its relevant logic directly. Only if an essential operation cannot be implemented with the available interfaces, identify that operation and explain what remains unverified.

## Root Cause
- RFC 9110 defines `Content-Type` as a singleton field
- Browser MIME extraction can treat a malformed combined field differently from a server parser; verify the actual browser and response context
- Some server-side parsers accept an initial MIME type while others reject the entire malformed value
- If the application validates the parsed type but sets the original unparsed value in the response header, the parser differential becomes exploitable

## Core Payload Pattern
```
application/json;,text/html
```
- Server-side parser sees `application/json`
- Browser sees `application/json;` then `text/html` and renders as HTML

## Library-Specific Payloads

### Python `email.message`
```
application/json;,text/html
```

### Python `googleapiclient.mimeparse`
```
application/json;=,text/html
```
or:
```
application/json;,text/html,=
```

### Strict parsers
Parsers like Express.js `content-type`, `busboy`, and `rigour.mime` may throw exceptions on invalid characters. In those cases, exploitability depends on error handling:
- if the application falls back unsafely, the bug may still be reachable
- if the application returns the original header value anyway, the differential still matters

### Chromium parenthesis quirk
```
application/json;,text/html(=
```
Test whether the deployed Chromium version treats the parenthesis as a MIME comment delimiter; record its actual interpretation.

## Vulnerable Code Pattern
```python
# DANGEROUS: validates parsed value but uses original in response
parsed = parse_mime(user_input)
if parsed != "application/json":
    return error
response.headers["Content-Type"] = user_input
```

Always emit the normalized parsed MIME type, never the original attacker-controlled value.

## Candidate Parser Comparisons

These examples are hypotheses to reproduce against the actual parser version. Do not infer a parser result or XSS from a library name alone.

| Parser | Payload | Result |
|--------|---------|--------|
| Chrome/Firefox | `application/json;,text/html` | `text/html` |
| Python `email.message` | `application/json;,text/html` | `application/json` |
| Python `werkzeug` | `application/json;,text/html` | `application/json` |
| Python `cgi` | `application/json;,text/html` | `application/json` |
| Python `googleapiclient` | `application/json;=,text/html` | `application/json` |
| Node `whatwg-mimetype` | `application/json;,text/html` | `application/json` |
| Node `content-type` | `application/json;,text/html` | Exception |
| PHP `fileeye/mimemap` | `application/json;,text/html` | `application/json` |

## Testing Steps
1. Find an endpoint where you control the response `Content-Type` value.
2. Confirm whether `X-Content-Type-Options: nosniff` is present.
3. Test `application/json;,text/html` and observe whether the browser renders the response as HTML.
4. If validation exists, identify the server-side parser and adjust the payload accordingly.
5. Confirm control of the response body and harmless script execution in the actual navigation or embedding context. Account for CSP, download disposition, sandboxing, and MIME enforcement; HTML rendering alone is not script execution.

## Indicators
- Parameters such as `type`, `content-type`, or `format` influence response MIME type
- `X-Content-Type-Options: nosniff` is present, so browser behavior depends on the explicit MIME type
- The server validates MIME types but reflects the original input into the response header

## Chain With
- `crlf-response-splitting`
- `web-cache-deception-path`
- `parser-differential-bypass`

## References
- https://lab.ctbb.show/research/parse-and-parse-mime-validation-bypass-to-xss-via-parser-differential
- https://github.com/BlackFan/content-type-research
