---
name: network-ops-methodology
description: "Load when performing network operations or Active Directory exploitation. Enforces enumeration-before-attack discipline, credential verification, trust boundary awareness, scope compliance, reversibility preference, and structured reporting. Prevents premature exploitation, credential misuse, and scope violations."
---

# Network Operations Methodology

## Execution boundary

Use the agent's provided execution interfaces to implement this method in standard-library code, or use exposed browser, HTTP/DNS, socket, and file operations. Do not discover, install, or invoke host utilities or external security tools, including via subprocesses; do not call provider SDKs or capability-specific helper APIs. Target API requests and source/payload snippets describe the application being assessed. A missing named tool is not a blocker: implement its relevant logic directly. Only if an essential operation cannot be implemented with the available interfaces, identify that operation and explain what remains unverified.

**The goal is verified compromise, not activity volume.** One confirmed credential with validated access is worth more than ten unverified hashes.

## Hard Rules

### 1. Enumerate before attacking — never guess when you can query

Do not launch attacks based on assumptions. Query LDAP, SMB, or DNS for the information first. Kerberoasting without confirming SPN existence, spraying credentials without enumerating the password policy, or attempting credential extraction without verifying the required access are all methodology failures.

**Before attacking, confirm:**
- What accounts, groups, and trusts exist?
- What is the password policy (lockout threshold, complexity)?
- What services are running and on which hosts?
- What access does the current credential set provide?

### 2. Verify every credential before relying on it

Never report credential access without testing authentication. A cracked hash that does not authenticate is not a valid credential. Use normal SMB/LDAP/WinRM authentication exchanges to confirm every recovered credential before using it for lateral movement or escalation.

**Before using a credential:**
- Test authentication against at least one in-scope target
- Confirm access level with an operation that requires the claimed privilege
- Record what the credential can access, not just that it exists

### 3. Map trust relationships before crossing domain boundaries

Never attempt lateral movement to another domain without first enumerating trust relationships. Blind cross-domain attacks waste time and create noise. Query directory trust objects and their effective direction and restrictions before planning inter-domain attack paths.

### 4. Verify scope at every step

Check the actual Rules of Engagement exclusions before targeting any host, account, or service. Excluded accounts must never be targeted, even if they appear vulnerable. Re-verify scope when moving to new network segments or domains.

### 5. Prefer reversible actions over destructive ones

Avoid operations that lock accounts, change production passwords, or corrupt AD objects unless explicitly authorized. Prefer read-only enumeration and non-destructive exploitation paths. When password changes are necessary for exploitation (e.g., RBCD setup), use dedicated machine accounts you create rather than modifying existing ones.

### 6. Track credential provenance

Every credential must have a recorded origin: how it was obtained (Kerberoasting, AS-REP analysis, host credential extraction, share access, etc.), from which host, and what access it grants. This chain enables accurate attack path reconstruction.

### 7. Validate hash type and format before cracking

Identify the credential format, account context, and encryption or hash type before evaluating password candidates. Use the matching cryptographic procedure for NTLM, Kerberos service tickets, or AS replies. A mismatched procedure produces false negatives.

### 8. Report findings immediately upon discovery

Record each finding as soon as it is confirmed rather than batching for later. Immediate, structured capture ensures no data is lost and keeps the freshest intelligence available for subsequent steps.

## Confidence Levels

Every reported finding must include a confidence assessment.

| Level | Criteria | AD-Specific Examples |
|---|---|---|
| **Confirmed** | Full attack path executed, access verified | Credential cracked and authenticated, authorized credential extraction completed, DA access verified |
| **Probable** | Strong indicators but verification incomplete | Hash cracked but auth not tested, delegation path identified but not exploited, ACL abuse path exists but not executed |
| **Suspected** | Pattern match or partial enumeration | SPN found but ticket not requested, potential Kerberoastable account, share accessible but contents not reviewed |

### Severity Calibration

| Impact | Severity | Example |
|---|---|---|
| Domain Admin / Enterprise Admin compromise | Critical | DCSync, Golden Ticket, forest trust abuse |
| Multiple host compromise or domain-wide credential access | High | NTDS dump, mass credential spray success, RBCD to server admin |
| Single host local admin or limited credential recovery | Medium | Single Kerberoasted service account, one share with sensitive data |
| Information disclosure without direct exploitation | Low | User list enumeration, password policy disclosure, SPN enumeration |

## Anti-patterns

| Anti-pattern | Example | Why it's wrong |
|---|---|---|
| Attack before enumerate | Attempting credential extraction without verifying the required access | Wastes time, creates noise, may trigger alerts |
| Unverified credentials | Reporting "DA compromise" from a cracked hash without auth check | Hash may be expired, disabled, or wrong format |
| Ignoring trust boundaries | Attempting DCSync in child domain with parent domain creds | Trust direction matters — verify before acting |
| Scope violation | Targeting an account explicitly excluded by the RoE | Violates the engagement boundary |
| Blind credential spray | Spraying without checking lockout policy | May lock accounts, violating reversibility rule |
| Premature credential extraction | Attempting host credential extraction before confirming required access | Command fails, alerts SOC, wastes step budget |
| Ignoring password policy | Spraying 50 passwords when lockout threshold is 5 | Account lockout disrupts access and may require administrative recovery |
| Orphan hashes | Cracking hashes without recording type, source, or target | Useless for attack path reconstruction |
| Sequential single-target focus | Spending entire budget on one host when others are available | Miss easier paths; breadth before depth |
| Reporting uninterpreted data | Listing raw responses without explaining their meaning | Unstructured dumps can't be reconstructed into an attack path later |

## Reporting Standards

Reports must:
- Classify each finding by type: host (noting role — domain controller or member server), user, credential, hash, share, or weakness
- Include credential provenance (source host, extraction method, verification status)
- State access level explicitly (local admin, domain user, DA, EA)
- Map weaknesses to specific misconfigurations (not "AD misconfiguration" but "unconstrained delegation on WEB01$")
- Separate confirmed access from suspected access
- Record attack paths as ordered sequences: initial access → escalation → objective
