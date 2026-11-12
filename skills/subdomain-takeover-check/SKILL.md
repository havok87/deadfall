---
name: subdomain-takeover-check
description: Ground-truth subdomain takeover candidates by checking CNAME resolution, verifying service availability, and validating fingerprint matches against can-i-take-over-xyz before reporting. Use when an agent or scanner flags a potential subdomain takeover, dangling CNAME, or unclaimed cloud resource.
---

# Subdomain Takeover Ground-Truth Check

## Execution boundary

Use the agent's provided execution interfaces to implement this method in standard-library code, or use exposed browser, HTTP/DNS, socket, and file operations. Do not discover, install, or invoke host utilities or external security tools, including via subprocesses; do not call provider SDKs or capability-specific helper APIs. Target API requests and source/payload snippets describe the application being assessed. A missing named tool is not a blocker: implement its relevant logic directly. Only if an essential operation cannot be implemented with the available interfaces, identify that operation and explain what remains unverified.

Validates subdomain takeover candidates against the canonical [can-i-take-over-xyz](https://github.com/EdOverflow/can-i-take-over-xyz) service registry.

## Procedure

1. **Resolve DNS** — use agent-exposed DNS operations or standard-library DNS code to inspect CNAME and A/AAAA records, follow the observed chain, and retain answers, TTLs, and resolver errors. Distinguish NXDOMAIN from a timeout or missing record type; neither a single failed lookup nor an empty CNAME answer proves cleanup.

2. **Inspect service references** — read the `can-i-take-over-xyz` entry and linked provider documentation using the available browser or agent-exposed HTTP interface. If unavailable, record that limitation and continue with the evidence at hand.

3. **Check status** — note whether the service is listed as `Vulnerable`, `Not Vulnerable`, or `Edge Case`. Confirm that the documented conditions apply to the current resource type and domain-binding rules.

4. **Match fingerprint** — inspect the subdomain's HTTP response, TLS behavior, and redirects. Compare the exact body with the service fingerprint, such as `NoSuchBucket` or a missing-site page. A generic error page can have other causes.

5. **Assess claimability** — distinguish a dangling resource from a resource an unrelated account can actually bind. A registry classification and matching fingerprint support a candidate; they do not prove that this particular name is claimable. Keep actual resource registration outside this validation procedure unless explicitly authorized.

6. **Confidence check** — base the verdict on the DNS chain, current service rules, fingerprint, and raw evidence. Mark unresolved claimability as suspected or INVESTIGATE.

## Output

Present the result to the user in this format:

```
## Subdomain Takeover: <subdomain>
- CNAME: <target>
- Service: <service name>
- Registry status: Vulnerable | Not Vulnerable | Edge Case | Not Listed
- Fingerprint match: Yes | No | N/A
- Confidence: <confidence level>
- Verdict: LIKELY VALID | INVESTIGATE | LIKELY FP
```

## Philosophy

**Prefer alerts over missed true positives.** This check adds confidence, not a gate. If the service is Not Listed or the fingerprint is ambiguous, flag it as INVESTIGATE — never silently drop.
