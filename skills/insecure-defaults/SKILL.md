---
name: insecure-defaults
description: "Detect fail-open insecure defaults: hardcoded secrets, weak auth, permissive security that allow apps to run insecurely in production. Use when auditing security configuration, reviewing environment variable handling, or analyzing deployment files."
---

# Insecure Defaults Detection

## Execution boundary

Use the agent's provided execution interfaces to implement this method in standard-library code, or use exposed browser, HTTP/DNS, socket, and file operations. Do not discover, install, or invoke host utilities or external security tools, including via subprocesses; do not call provider SDKs or capability-specific helper APIs. Target API requests and source/payload snippets describe the application being assessed. A missing named tool is not a blocker: implement its relevant logic directly. Only if an essential operation cannot be implemented with the available interfaces, identify that operation and explain what remains unverified.

Finds **fail-open** vulnerabilities where apps run insecurely with missing configuration.

- **Fail-open candidate:** `SECRET = env.get('KEY') or 'default'` -- App runs with weak secret
- **Missing-value rejection:** `SECRET = env['KEY']` -- App crashes if missing

## Exclusions to Verify

The following are usually outside production impact, but first confirm they cannot reach a deployed configuration:

- Test fixtures in `test/`, `spec/`, `__tests__/`
- Example/template files (`.example`, `.template`, `.sample`)
- Documentation examples in README.md or docs/
- Build-time configuration replaced during deployment
- Crash-on-missing behavior (fail-secure)

## Workflow

### 1. SEARCH: Find Insecure Defaults

Search `**/config/`, `**/auth/`, `**/database/`, and env files for:
- **Fallback secrets:** `getenv.*\) or ['"]`, `process\.env\.[A-Z_]+ \|\| ['"]`
- **Hardcoded credentials:** `password.*=.*['"][^'"]{8,}['"]`, `api[_-]?key.*=.*['"][^'"]+['"]`
- **Weak defaults:** `DEBUG.*=.*true`, `AUTH.*=.*false`, `CORS.*=.*\*`
- **Crypto algorithms:** `MD5|SHA1|DES|RC4|ECB` in security contexts

### 2. VERIFY: Trace Runtime Behavior

- When is this code executed? (Startup vs. runtime)
- What happens if the configuration variable is missing?
- Is there validation that enforces secure configuration?

### 3. CONFIRM: Production Impact

- If deployment always supplies and validates the value, record that mitigating condition; a fallback in unreachable code is not automatically a production vulnerability.
- If a reachable deployment uses a weak default, establish its actual authentication, confidentiality, or integrity effect and calibrate severity from that evidence.

### 4. REPORT: with Evidence

```
Finding: Hardcoded JWT Secret Fallback
Location: src/auth/jwt.ts:15
Pattern: const secret = process.env.JWT_SECRET || 'default';
Verification: App starts without JWT_SECRET; secret used in jwt.sign()
Exploitation: Attacker forges JWTs using 'default', gains unauthorized access
```

## Quick Verification Checklist

| Category | Pattern | Verify | Skip |
|----------|---------|--------|------|
| Fallback Secrets | `env.get(X) or Y` | App starts without var? Used in crypto/auth? | Test fixtures |
| Default Credentials | Hardcoded user/pass | Active in deploy? No override? | Disabled accounts |
| Fail-Open Security | `AUTH_REQUIRED = env.get(X, 'false')` | Default is insecure? | Default is secure |
| Weak Crypto | MD5/SHA1/DES in security | Used for passwords/tokens? | Non-security checksums |
| Permissive Access | CORS `*`, permissions `0777` | Default allows unauth access? | Justified permissiveness |
| Debug Features | Stack traces, introspection | Enabled by default? In responses? | Logging-only |

For detailed examples and counter-examples, see [references/examples.md](references/examples.md).
