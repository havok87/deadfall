---
name: type-confusion-testing
description: "Exploit type confusion vulnerabilities where applications receive unexpected data types (array instead of string, null instead of integer, object instead of scalar). Use when testing parameter handling, auth bypasses, or input validation across PHP, Ruby, JS, Python, Java, and Go."
---

# Type Confusion Testing

## Execution boundary

Use the agent's provided execution interfaces to implement this method in standard-library code, or use exposed browser, HTTP/DNS, socket, and file operations. Do not discover, install, or invoke host utilities or external security tools, including via subprocesses; do not call provider SDKs or capability-specific helper APIs. Target API requests and source/payload snippets describe the application being assessed. A missing named tool is not a blocker: implement its relevant logic directly. Only if an essential operation cannot be implemented with the available interfaces, identify that operation and explain what remains unverified.

Applications assume parameters arrive as specific types. When they don't, security checks fail, queries change shape, and comparisons produce unexpected results.

## Core Concept

```
Developer expects: email=user@example.com  (string)
Attacker sends:    email[]=user@example.com&email[]=attacker@example.com  (array)

Developer expects: admin=false  (boolean)
Attacker sends:    admin=1  (integer that coerces to true)
```

## Testing Methodology

### Step 1: Identify Target Parameters

Focus on parameters that control authentication, authorization, business logic, and data retrieval.

### Step 2: Send Type Variants

| Original Type | Test With | Query String | JSON |
|--------------|-----------|-------------|------|
| String | Array | `param[]=value` | `{"param": ["value"]}` |
| String | Integer | `param=0` | `{"param": 0}` |
| String | Boolean | `param=true` | `{"param": true}` |
| String | Null | `param=` | `{"param": null}` |
| String | Object | `param[key]=value` | `{"param": {"key": "value"}}` |
| Integer | Negative | `param=-1` | `{"param": -1}` |
| Integer | Zero | `param=0` | `{"param": 0}` |
| Integer | Large | `param=99999999999` | `{"param": 99999999999}` |
| Any | Mixed array | N/A | `{"param": [1, "a", null, true]}` |

Query-string values ordinarily begin as text. Bracket notation, empty values, numeric conversion, and array/object construction depend on the request parser; `param=` is not universally null. Verify the parsed value before interpreting the table.

### Step 3: Analyze Responses

| Response | Signal |
|----------|--------|
| 500 / stack trace | Type not handled -- info leak, potential DoS |
| Different status code | Type influences control flow |
| Different body length | Type changes query results |
| Same 200 as valid input | Type confusion may have bypassed validation |

### Step 4: Exploit

Determine what security check was bypassed, craft payload for impact, document the chain.

## Techniques by Language

See [references/language-techniques.md](references/language-techniques.md) for detailed exploitation techniques across PHP, Ruby, JavaScript, Python, Java, and Go.

### Quick Hits

**PHP magic hash bypass (password/token comparison):**
```php
// if ($user_hash == $input_hash) — loose comparison
// MD5("240610708")  = "0e462097431906509019562988736854"
// MD5("QNKCDZO")   = "0e830400451993494058024219903391"
// Both == 0 in loose comparison
```

**PHP array injection:**
```php
// Historical PHP versions could warn and return NULL for an array argument.
// Modern versions can throw TypeError; verify the deployed version and error handling.
// Investigate only if the actual result reaches a loose comparison with 0.
```

**JSON boolean bypass:**
```json
{"otp": true}
// if compared with == in PHP: true == "123456" → true → OTP bypass
```

**NoSQL injection via type:**
```json
{"username": "admin", "password": {"$ne": ""}}
// Candidate only if the application passes an attacker-controlled operator object
// directly into its query. The predicate matches nonempty values, not every document.
```

## Detection in Source Code

Inspect source expressions and their surrounding data flow:

- PHP: loose `==`, `strcmp`, and `in_array`/`array_search` without strict comparison where required.
- JavaScript: loose equality where attacker-controlled values can have different types.
- Python: truthiness checks on request values that conflate missing, empty, false, and zero.

Confirm the actual parser's output type and the runtime version before testing an apparent bypass. A source match alone is not a finding.

## Related Skills

- **libmagic-type-confusion** -- File MIME type confusion
- **auth-matrix-testing** -- Type confusion as IDOR/auth bypass vector
- **parser-differential-bypass** -- Type interpretation differs between layers
- **orm-filter-data-leak** -- NoSQL operator injection via type confusion
- **custom-sanitizer-audit** -- Sanitizers that assume string input
