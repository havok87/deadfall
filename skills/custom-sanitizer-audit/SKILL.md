---
name: custom-sanitizer-audit
description: "Audit custom sanitization functions for bypass vulnerabilities using the Five-Point Checklist and ordering analysis. Use when encountering homegrown sanitize/filter/clean/escape functions, reviewing input validation, or testing custom security wrappers."
---

# Custom Sanitizer Audit

## Execution boundary

Use the agent's provided execution interfaces to implement this method in standard-library code, or use exposed browser, HTTP/DNS, socket, and file operations. Do not discover, install, or invoke host utilities or external security tools, including via subprocesses; do not call provider SDKs or capability-specific helper APIs. Target API requests and source/payload snippets describe the application being assessed. A missing named tool is not a blocker: implement its relevant logic directly. Only if an essential operation cannot be implemented with the available interfaces, identify that operation and explain what remains unverified.

Audit custom security functions against the syntax and context of the final consumer. A suspicious implementation is a candidate; a finding requires a reachable input that crosses the intended security boundary.

## The Five-Point Checklist

Evaluate all five points where applicable. A failed check suggests a test case, not an automatic bypass; case sensitivity and replacement behavior must match the consumer.

### 1. Case-Insensitive?

```php
// BYPASSABLE: strpos() not stripos()
if (strpos($input, 'SELECT') !== false) { block(); }
// Bypass: select, SeLeCt

// Addresses this case-sensitivity issue only: stripos()
if (stripos($input, 'SELECT') !== false) { block(); }
```

### 2. Global Replacement?

```javascript
// BYPASSABLE: first match only
input.replace("../", "")
// Input: "....//etc/passwd" → "../etc/passwd"

// Replaces all matches in one pass; not a complete traversal defense
input.replace(/\.\.\//g, "")
```

### 3. Recursive?

After one pass of removal, does the remaining string reconstitute the blocked pattern?

```
Input:    <scrip<script>t>alert(1)</scrip</script>t>
Pass 1:   inner <script> removed → <script>alert(1)</script>  ← XSS
```

**Test:** Nest the blocked string inside itself. If the sanitizer runs once, the outer halves collapse into the blocked string.

### 4. Complete?

Does the blocklist cover all dangerous variants?

```javascript
// BYPASSABLE: blocks <script> but not event handlers
input.replace(/<script[^>]*>.*?<\/script>/gi, "");
// Bypass: <img onerror=alert(1) src=x>, <svg onload=alert(1)>
```

### 5. Consistent Across All Routes?

Is the sanitizer applied uniformly to every entry point?

Inspect the sanitizer definition and every call site. Compare the routes receiving equivalent input and trace any route that omits the sanitizer to its final sink.

## Ordering Bugs: Validate-Then-Transform

The sanitizer may be correct in isolation but applied in the wrong order relative to data transformations. See [references/ordering-bugs.md](references/ordering-bugs.md) for patterns.

**General Rule:** decode/normalize/transform FIRST, sanitize LAST, use IMMEDIATELY. Any operation between sanitization and use is a potential bypass.

## The Sixth Check: Security Gate with No Bailout

```php
// VULNERABLE: check exists but doesn't stop execution
if (!is_valid_input($data)) {
    $error = true;  // flag set, never checked before dangerous op
}
execute_query($data);  // runs regardless
```

For every security check, follow the control flow and verify that rejection prevents the dangerous operation. Early returns, exceptions, and correctly structured conditional branches can all enforce the boundary.

## Detection Workflow

### Step 1: Find All Custom Security Functions

Inspect function definitions and call sites containing `sanitiz`, `filter`, `clean`, `escap`, or `valid`, along with deny-list variables such as `blocked`, `blacklist`, `blocklist`, `forbidden`, `banned`, and `disallowed`. Read the surrounding code rather than treating a name match as evidence.

### Step 2: Audit Each Function

```
Function: sanitize_input() at src/utils/security.php:42
| Check              | Result | Evidence                          |
|--------------------|--------|-----------------------------------|
| Case-insensitive?  | FAIL   | Uses strpos() not stripos()       |
| Global replacement?| PASS   | Uses str_replace() (global in PHP)|
| Recursive?         | FAIL   | Single pass, nesting bypasses     |
| Complete?          | FAIL   | Missing UNION, HAVING keywords    |
| Consistent?        | FAIL   | Not called in /api/v2/export      |
```

### Step 3: Check Ordering

Trace data flow backward AND forward from each sanitizer call site. See [references/ordering-bugs.md](references/ordering-bugs.md).

### Step 4: Test Bypasses

For each applicable failed check, construct a bounded test case and verify its path through the actual consumer. Record negative controls and distinguish an unsafe pattern from a demonstrated bypass.

## Anti-Patterns by Language

See [references/anti-patterns.md](references/anti-patterns.md) for the full table of common anti-patterns across PHP, JS, Python, Ruby, Java, and Go.

## Related Skills

- **parser-differential-bypass** -- sanitizer and consumer parse input differently
- **unicode-normalization-bypass** -- Unicode NFKC/NFKD undoes sanitization
- **dompurify-mxss-bypass** -- DOMPurify sanitizer bypass
- **insecure-defaults** -- sanitizer has fail-open behavior on error
