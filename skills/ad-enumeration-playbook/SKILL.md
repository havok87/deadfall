---
name: ad-enumeration-playbook
description: Prioritize Active Directory enumeration by domain context, identities, computers, delegation, and ACLs; connect observed permissions and configuration to justified follow-up tests.
---

# AD Enumeration Playbook

## Execution boundary

Use the agent's provided execution interfaces to implement this method in standard-library code, or use exposed browser, HTTP/DNS, socket, and file operations. Do not discover, install, or invoke host utilities or external security tools, including via subprocesses; do not call provider SDKs or capability-specific helper APIs. Target API requests and source/payload snippets describe the application being assessed. A missing named tool is not a blocker: implement its relevant logic directly. Only if an essential operation cannot be implemented with the available interfaces, identify that operation and explain what remains unverified.

Build the attack-surface map before choosing an attack. Obtain facts from authorized directory, DNS, SMB, and host-management access. Each phase supplies prerequisites for the next; do not infer an attack condition from a name or banner alone.

## Phase 1: Domain Context

| Task | Evidence to obtain |
|---|---|
| Identify domain controllers | Domain discovery records, directory naming contexts, and host role |
| Map domain/forest trusts | Trust objects, direction, type, transitivity, and restrictions |
| Retrieve password policy | Effective lockout threshold, observation window, duration, and applicable fine-grained policies |
| Identify functional level | Domain and forest configuration relevant to the planned technique |

Trust direction must be established before planning cross-domain movement. A delegation flag on an account is not a substitute for enumerating domain trusts.

## Phase 2: Users and Groups

| Task | Priority signal |
|---|---|
| Enumerate users | Privileged identities, service accounts, and sensitive descriptions |
| Enumerate groups | Administrative and application-specific privilege groups |
| Resolve recursive membership | Indirect membership that changes effective privilege |
| Identify service principal names | Candidate accounts for service-ticket analysis |
| Check preauthentication requirements | Accounts for which AS-REP analysis may be applicable |

Confirm that each candidate is in scope and that the observed flag or attribute applies to the actual account being tested.

## Phase 3: Computers and Services

| Task | Priority signal |
|---|---|
| Enumerate computers | OS identity, enabled state, role, and stale account evidence |
| Inspect authorized session data | Where privileged users are active |
| Verify local administrative access | Hosts where current credentials grant the required privilege |
| Enumerate accessible shares | Effective read/write rights and relevant configuration or credential material |

Distinguish a share being listed from permission to list its contents, read a file, or write a file.

## Phase 4: Delegation, ACLs, and Certificates

| Configuration | Required evidence |
|---|---|
| Unconstrained delegation | Applicable delegation flags and account/host context |
| Constrained delegation | Allowed service targets and protocol-transition conditions |
| Resource-based constrained delegation | Effective permission to change `msDS-AllowedToActOnBehalfOfOtherIdentity` |
| Object ACLs | Effective GenericAll, WriteDACL, WriteOwner, or relevant attribute rights |
| AD CS templates and enrollment | Template flags, enrollment permissions, issuance requirements, and reachable enrollment services |

## Signal to Next Action

| Signal | Follow-up |
|---|---|
| User account with an SPN | Evaluate service-ticket exposure, then verify any recovered credential |
| Preauthentication disabled | Evaluate AS-REP exposure and verify any recovered credential |
| Writable object or DACL | Determine the exact object change and resulting privilege |
| Unconstrained delegation host | Assess whether authentication can yield a usable delegated ticket |
| Constrained delegation path | Check impersonation prerequisites and permitted service targets |
| Vulnerable certificate configuration | Determine whether enrollment can produce a certificate usable as the target identity |
| Readable share | Inspect authorized files for actionable information |
| Password hint or candidate secret | Test only within the password policy and engagement limits |
| Stale computer account | Confirm ownership and account-control conditions before proposing takeover |

Use `ad-attack-patterns` for the corresponding prerequisites, ordered actions, success criteria, and cleanup. Keep negative results and unverified conditions visible so later tests do not treat an enumeration hint as confirmed access.
