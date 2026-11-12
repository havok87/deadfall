---
name: ad-attack-patterns
description: Active Directory attack-chain reasoning for Kerberoasting, AS-REP roasting, delegation, certificates, replication rights, relaying, credential reuse, and lateral movement, with explicit prerequisites and verification.
---

# AD Attack Patterns

## Execution boundary

Use the agent's provided execution interfaces to implement this method in standard-library code, or use exposed browser, HTTP/DNS, socket, and file operations. Do not discover, install, or invoke host utilities or external security tools, including via subprocesses; do not call provider SDKs or capability-specific helper APIs. Target API requests and source/payload snippets describe the application being assessed. A missing named tool is not a blocker: implement its relevant logic directly. Only if an essential operation cannot be implemented with the available interfaces, identify that operation and explain what remains unverified.

Use protocol operations and observed permissions to plan a chain. The sequences below specify the behavior to implement; they do not require an external attack framework or capability API. Apply `network-ops-methodology` and `ad-enumeration-playbook` before acting.

## Kerberoasting

**Prerequisites:** Valid domain access sufficient to request a service ticket and an in-scope account with an SPN.

1. Confirm the account/SPN mapping.
2. Request the service ticket through Kerberos.
3. Identify its encryption type and the password-derived material needed for authorized offline candidate verification.
4. Evaluate candidate passwords against the ticket material using the matching cryptographic procedure.
5. Verify any recovered credential through normal authentication and identify its actual access.

**Success:** A candidate authenticates as the intended account; a ticket or candidate password alone is incomplete evidence.

## AS-REP Roasting

**Prerequisites:** In-scope usernames and an account that does not require Kerberos preauthentication.

Request an AS response, preserve the relevant encrypted material and encryption type, evaluate candidate passwords with the matching procedure, and verify any recovered credential against the intended account.

## Resource-Based Constrained Delegation

**Prerequisites:** Effective write permission on the target's `msDS-AllowedToActOnBehalfOfOtherIdentity` and control of a suitable service/computer account.

1. Confirm the effective object permission.
2. Use a dedicated controlled account, creating one only when authorized.
3. Set the target's delegation configuration to permit that account.
4. Perform the applicable S4U2Self/S4U2Proxy exchanges for an authorized test identity and target service.
5. Authenticate to that service with the resulting ticket and verify the identity and access.

Restore the original delegation configuration and remove any temporary account. Preserve its prior value before changing it.

## AD CS

**Prerequisites:** A reachable enrollment path, usable credentials where required, and a specific template or enrollment configuration that enables impersonation.

1. Inspect template properties, enrollment rights, and issuance requirements.
2. Determine whether the requested identity or usage can differ from the requester's legitimate identity.
3. Request a certificate only through the authorized test path.
4. Authenticate with the certificate where applicable.
5. Verify the resulting identity and effective access.

Relevant configurations include enrollee-supplied subject/SAN (ESC1), permissive EKU (ESC2), enrollment-agent usage (ESC3), writable templates (ESC4), and relayable HTTP enrollment (ESC8). A configuration label alone does not prove the full chain. Restore modified templates and remove temporary material.

## DCSync

**Prerequisites:** Effective directory replication rights covering the intended operation and explicit scope for the affected identities.

Verify replication permissions on the domain object, request only the authorized replication data through the directory replication protocol, and distinguish successfully returned material from verified credential access. Preserve account identity, format, and provenance when analyzing any recovered material.

## Kerberos Relay and Unconstrained Delegation

**Prerequisites:** Control of an applicable unconstrained-delegation service and a permitted way to cause a target to authenticate.

1. Verify delegation and authentication conditions.
2. Establish the receiving service before triggering authentication.
3. Trigger one scoped authentication attempt.
4. Determine whether a delegated ticket was actually received and is usable.
5. Test only the authorized access implied by that ticket.

Do not infer a delegated ticket from an incoming connection alone. Stop listeners and remove temporary configuration after testing.

## NTLM Relay

**Prerequisites:** A source that will authenticate and a destination that accepts the relayed authentication without the relevant signing, binding, or protocol protections.

1. Establish the relay destination, protocol, and intended effect.
2. Start the receiving/forwarding flow before triggering source authentication.
3. Forward the authentication exchange and observe the destination result.
4. Verify the actual authorized effect: a directory change, certificate enrollment, or host access.
5. Stop the receiver and restore test changes.

Possible destinations include LDAP/LDAPS, HTTP certificate enrollment, and SMB. Determine the destination's protections and the authenticated identity's permissions before choosing an effect.

### Authentication Triggers

| Surface | Protocol context | Prerequisite to inspect |
|---|---|---|
| Encrypted-file RPC | MS-EFSRPC | Accessible interface and applicable authentication requirements |
| Print spooler RPC | MS-RPRN | Enabled and reachable print service |
| Distributed filesystem RPC | MS-DFSNM | Applicable DFS service/interface |
| File-server VSS RPC | MS-FSRVP | Applicable file-server/VSS service |

Choose from services actually present; avoid assuming any trigger works unauthenticated or across all patch levels.

## Credential Spraying

**Prerequisites:** An authorized user list, effective lockout policies, and a defined attempt budget.

Verify the observation window and existing failure state before attempting a candidate. Make a bounded set of normal authentication attempts, track per-account failures, and stop before risking lockout. Confirm successful authentication and access separately. A fixed formula based only on the lockout threshold is insufficient when prior failures are unknown.

## Lateral Movement

Use a verified credential only against in-scope hosts where its access has been established.

| Mechanism | Operational considerations |
|---|---|
| WMI | Requires relevant management access; may leave process and authentication evidence |
| DCOM | Requires reachable activation/object permissions and a usable object |
| Remote service | Creates service-related state and may involve uploaded content |
| Scheduled task | Creates task state that must be removed |

Select an authorized mechanism from actual host capabilities. Execute a benign identity check, verify the execution context, and inspect only the host information needed for the objective. Access to local credential material is a separate permission and scope decision. Remove temporary services, tasks, and files.

## Credential Reuse

Test reuse systematically across authorized SMB, LDAP, WinRM, RDP, and share-access surfaces. Authentication success, local administrator access, interactive logon, and permission to read a particular file are distinct results. Newly recovered credentials require their own provenance, validation, and scope checks before another step.
