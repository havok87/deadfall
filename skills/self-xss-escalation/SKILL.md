---
name: self-xss-escalation
description: Assess whether self-XSS crosses into another user's browser through login CSRF, cookie tossing, or session confusion. Use when script execution is initially limited to attacker-owned account data.
---

# Self-XSS Escalation

## Execution boundary

Use the agent's provided execution interfaces to implement this method in standard-library code, or use exposed browser, HTTP/DNS, socket, and file operations. Do not discover, install, or invoke host utilities or external security tools, including via subprocesses; do not call provider SDKs or capability-specific helper APIs. Target API requests and source/payload snippets describe the application being assessed. A missing named tool is not a blocker: implement its relevant logic directly. Only if an essential operation cannot be implemented with the available interfaces, identify that operation and explain what remains unverified.

Prove each boundary separately: attacker-controlled content executes, another controlled browser reaches that content, and the execution gains access or authority beyond the attacker's account. Execution in an attacker session inside someone else's browser is not by itself account takeover.

Use two test accounts and isolated browser profiles with synthetic markers. Remove stored payloads, test cookies, and grants after the proof.

## 1. OAuth login CSRF

1. Begin an OAuth flow for test account A and retain its unconsumed callback URL.
2. Navigate test browser B to that callback in the same navigation context an attacker could cause.
3. Determine whether `state`, PKCE, session binding, redirect URI validation, or a confirmation screen prevents session substitution.
4. If browser B becomes account A, visit the page containing A's harmless stored script marker.

Example candidate navigation:

```html
<a href="https://target.example/auth/callback?code=TEST_CODE&amp;state=TEST_STATE">Continue</a>
```

A top-level navigation, frame, image, and cross-origin request send different cookies and face different restrictions. Test the real delivery mechanism; do not assume an image request reproduces a navigation. Use fresh codes before expiry and avoid replaying a consumed code as a control.

Check whether `state` is actually bound to the initiating session, merely checked for presence, or sourced from an attacker-settable cookie. Cookie injection is a separate prerequisite, not a property of every subdomain.

## 2. Cookie-size interference

If a controlled same-site origin can set parent-domain cookies, excess cookie bytes may cause request rejection before callback handling. Increase a test cookie's size in small, bounded steps in an isolated profile and record the first rejection. Browser storage limits, eviction, and server header limits vary.

This is a request-availability effect, not automatic logout. Establish whether a subsequent supported flow changes the session; stop if the profile cannot recover. Keep a list of each test cookie's name, domain, and path and expire it with the same attributes immediately afterward. Do not use uncontrolled loops or affect a real user's browser.

## 3. Path-specific cookie precedence

Candidate from an origin permitted to set the cookie domain:

```javascript
document.cookie = "session=TEST_ACCOUNT_A_TOKEN; Path=/app/vulnerable-page; Domain=target.example; Secure; SameSite=Lax";
```

Observe the actual request `Cookie` header and the session selected by the server. Browsers may send duplicate names with different paths, but backend first/last-value handling varies. Host-only cookie names, cookie prefixes, public-suffix rules, and domain ownership can prevent the candidate. An HttpOnly value cannot be read by script, and access to another cookie must be demonstrated separately.

## 4. Chain and assess the remaining authority

```text
Store benign XSS marker in account A.
Cause browser B to enter A's session through a proven primitive.
Confirm the marker executes in browser B on the intended origin.
Demonstrate access to a synthetic B-owned secret or a B-authorized action,
if any B authority remains available after the session change.
```

Inspect local storage, IndexedDB, session boundaries, cookie path behavior, and cross-window messaging only as needed to identify the actual remaining authority. Use a local marker or controlled readback; do not export real tokens. If all subsequent actions run solely as A, report the narrower effect.

## Browser isolation controls

COOP can sever cross-window references when browsing context groups change. Direct navigation or form-based delivery may have different requirements, but none automatically bypass state checks, cookie restrictions, or framing policy. Record opener availability and origin at each step. Missing COOP or `SameSite=Lax` alone is not evidence of exploitability.

Related methods: `oauth-flow-hijack` for callback interruption/leakage, `cspt-xss` for the initial content primitive, and `csp-bypass` when script execution is blocked.
