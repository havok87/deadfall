---
name: ssti-error-based-detection
description: Error-based blind SSTI detection using polyglot payloads and error message differentials to fingerprint template engines. Use when template injection is suspected but output appears blind, or when you need to identify the template engine before escalation.
---

# SSTI Error-Based Detection

## Execution boundary

Use the agent's provided execution interfaces to implement this method in standard-library code, or use exposed browser, HTTP/DNS, socket, and file operations. Do not discover, install, or invoke host utilities or external security tools, including via subprocesses; do not call provider SDKs or capability-specific helper APIs. Target API requests and source/payload snippets describe the application being assessed. A missing named tool is not a blocker: implement its relevant logic directly. Only if an essential operation cannot be implemented with the available interfaces, identify that operation and explain what remains unverified.

## Pattern
- Template injection suspected but no reflected output observed
- Application renders verbose error messages on invalid input
- Need to identify template engine before escalation
- Time-based blind SSTI too slow or unreliable

## Workflow

### 1. Compare syntax errors
Through the target's existing HTTP request interface, submit a bounded template-syntax probe in the suspected input field and compare it with a normal control. Preserve the application's request format and encoding.

**Checkpoint:** An error change shows different processing, not necessarily template evaluation. Look for a template-specific stack frame, parser diagnostic, or source evidence tying the input to the renderer.

### 2. Fingerprint engine via syntax and errors

| Candidate engine | Example input value | Corroborating evidence |
|---|---|---|
| Jinja2 | `{{7*'7'}}` | Jinja-specific exception/module names or renderer source |
| Twig | `{{7*7}}` | Twig-specific parser or stack information |
| FreeMarker | `${7*7}` | FreeMarker-specific diagnostic or source |
| ERB | `<%= 7*7 %>` | ERB renderer context; generic SyntaxError alone is insufficient |
| Velocity | `#set($x=7*7)$x` | Velocity-specific evaluation/parser information |

Valid expressions may evaluate without producing errors. Generic `AttributeError`, `SyntaxError`, or number-format errors do not uniquely identify an engine. Compare syntax families and consult the observed renderer rather than assuming a one-to-one error mapping.

### 3. Confirm evaluation
If output is visible, change the arithmetic operands and verify that the result changes accordingly. A lone `49` or `7777777` could be reflected or static content. If output remains blind, record the strength of the error evidence and the unresolved engine or evaluation assumptions.

## Indicators
- Consistent engine-specific diagnostics across controlled probes
- Stack trace contains engine class names
- Error message includes partial evaluation result

## Chain With
- ssrf-redirect-loop (reach internal template services via SSRF)

## Reference
https://portswigger.net/research/server-side-template-injection
