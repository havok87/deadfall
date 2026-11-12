---
name: vuln-kb
description: Local vulnerability knowledge base with CWE references, attack playbooks by tech stack, and detection signatures. Use when you need vulnerability context for a specific CWE, attack strategies for a technology stack, detection signatures for static analysis, or mapping between static analysis signals and vulnerability classes.
---

# Vulnerability Knowledge Base

## Execution boundary

Use the agent's provided execution interfaces to implement this method in standard-library code, or use exposed browser, HTTP/DNS, socket, and file operations. Do not discover, install, or invoke host utilities or external security tools, including via subprocesses; do not call provider SDKs or capability-specific helper APIs. Target API requests and source/payload snippets describe the application being assessed. A missing named tool is not a blocker: implement its relevant logic directly. Only if an essential operation cannot be implemented with the available interfaces, identify that operation and explain what remains unverified.

Quick-reference for vulnerability classes, CWE mappings, and detection patterns. For full checklists and analysis strategies, see reference files in this directory.

## Lookup Workflow

1. **Identify signal** -- what did you find? (static analysis match, HTTP traffic pattern, error message)
2. **Map to vuln class** -- use the Signal -> Vulnerability table below
3. **Get CWE details** -- find the matching CWE section for test strategy and detection signals
4. **Verify** -- apply the direct request comparisons and source/traffic inspection patterns below

**Checkpoint:** Before reporting, confirm you have: CWE ID, working PoC, and impact statement.

## Signal -> Vulnerability Mapping

| Signal Pattern | Potential Vulnerability | Priority |
|---|---|---|
| `dangerouslySetInnerHTML` | DOM XSS (React) | High |
| `innerHTML` assignment | DOM XSS (vanilla JS) | High |
| `addEventListener('message')` | postMessage XSS / cross-origin abuse | High |
| `location.href` / `window.location` assignment | Open redirect / javascript: XSS | Medium |
| Hardcoded JWT / API keys in JS | Credential exposure | Critical |
| API paths with numeric IDs | IDOR candidates | Medium |
| `__schema` / `__type` in requests | GraphQL introspection | Medium |

## CWE Quick Reference

### Injection (OWASP A03)

| CWE | Name | Key Signal |
|-----|------|------------|
| CWE-89 | SQL Injection | Error messages with SQL syntax, boolean response differences |
| CWE-78 | OS Command Injection | Command output in response, time delays |
| CWE-79 | XSS | Unencoded reflection in HTML context |
| CWE-94 | Code Injection | Dynamic code execution via eval/Function |
| CWE-917 | Expression Language Injection | Template syntax in output (`49` from `{{7*7}}`) |

### Broken Access Control (OWASP A01)

| CWE | Name | Test Strategy |
|-----|------|---------------|
| CWE-639 | IDOR | Two accounts, cross-access resources |
| CWE-862 | Missing Authorization | Access without token/session |
| CWE-863 | Incorrect Authorization | Vertical/horizontal privilege escalation |
| CWE-22 | Path Traversal | `../` sequences to escape directory |

### SSRF (CWE-918)

| Pattern | Test | Impact |
|---------|------|--------|
| URL parameter | `url=http://127.0.0.1` | Internal network access |
| Webhook URL | Callback to internal IP | Internal service interaction |
| PDF/Image generation | Embed internal URL | Blind SSRF via render |

Detection: parameters named `url`, `fetch`, `proxy`, `callback`, `webhook`, `redirect`, `href`, `src`.

### CORS Misconfiguration (CWE-942)

Send HTTP requests through the agent-exposed interface to the same endpoint with a controlled `Origin`, first without credentials and then with a controlled authenticated session. Inspect the complete CORS response headers, including `Access-Control-Allow-Origin`, `Access-Control-Allow-Credentials`, and relevant preflight behavior.

**Reporting standard:** Origin reflection alone is insufficient. Demonstrate that a controlled cross-origin page can read protected data under the tested cookie and credential policy. State-changing requests require separate CSRF/authorization analysis; CORS response permissions are not themselves a CSRF defense.

## HTTP Traffic Inspection Patterns

| Candidate | Inspect |
|---|---|
| IDOR | Numeric or predictable identifiers in resource paths; compare two controlled identities |
| SSRF | `url`, `uri`, `href`, `src`, `redirect`, `callback`, `proxy`, or `fetch` parameters reaching a server-side request |
| Credentials in URLs | `token`, `key`, `api_key`, `secret`, `auth`, or `session` values and where the URL is exposed |
| Error disclosure | `exception`, `traceback`, stack traces, syntax errors, and `SQLSTATE`, attributed to the responsible component |

Names and signatures identify review candidates. Trace the actual source, consumer, authorization boundary, and observable impact.

## Reference Files

- [testing-checklist.md](testing-checklist.md) -- Full testing checklist by category
- [analysis-strategies.md](analysis-strategies.md) -- Six analysis lenses (taint, trust boundary, business logic, config audit, race conditions, cross-context)
