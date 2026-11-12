---
name: oauth-flow-hijack
description: Test OAuth callback interruption, authorization-code leakage, browsing-context reuse, PKCE enforcement, and identity-binding flaws. Use when assessing OAuth flows with a redirect, framing, cookie, or same-origin script primitive.
---

# OAuth Flow Hijack Techniques

## Execution boundary

Use the agent's provided execution interfaces to implement this method in standard-library code, or use exposed browser, HTTP/DNS, socket, and file operations. Do not discover, install, or invoke host utilities or external security tools, including via subprocesses; do not call provider SDKs or capability-specific helper APIs. Target API requests and source/payload snippets describe the application being assessed. A missing named tool is not a blocker: implement its relevant logic directly. Only if an essential operation cannot be implemented with the available interfaces, identify that operation and explain what remains unverified.

Use two controlled accounts and browser sessions. Record the authorization request, callback, token exchange, state binding, PKCE parameters, and final local account identity. Treat code exposure, redeemability, and account compromise as separate claims. Redact codes and tokens and revoke test grants afterward.

## 1. Stop callback consumption

These are hypotheses to test in the actual browser and application:

- **Navigation throttling:** repeated navigation may block a client-side redirect, leaving an unconsumed callback URL visible. Bound attempts; do not assume a particular browser limit.
- **Sandbox without `allow-forms`:** an allowed frame may run scripts while automatic form submission is blocked. Confirm that framing is permitted and that the sandbox blocks the relevant completion step.
- **Malformed navigation target:** dangling markup in an attacker-influenced redirect may cause navigation rejection. Confirm which component rejects it.
- **Oversized `state` or callback-path cookies:** request-size rejection may occur before the code is consumed. Use a test profile and remove test cookies immediately; a 414/431/500 alone does not establish that the code remains valid.
- **Callback filtering:** a WAF rejection may prevent the application from processing the callback. Compare a valid control and determine whether the rejected code can still be redeemed in the controlled flow.

## 2. Establish a readable code-leak channel

A stopped redirect does not make a cross-origin URL readable. Check actual origin access, referrer policy, and browser isolation at every step.

- Inspect permitted Navigation API/history entries after a controlled failed navigation. Navigation to `about:blank` does not by itself grant access to cross-origin history.
- Check open redirects or allowed telemetry destinations for callback artifacts using synthetic codes or a controlled account. A telemetry integration is relevant only if the attacker can read the destination data.
- For callbacks using `postMessage`, record the destination origin, message contents, receiver origin checks, and `event.source` checks.

## 3. Predictable popup or iframe names

For `window.open(url, "fixedName")`:

1. Create a controlled browsing context with the same name where permitted by browser context-group and origin rules.
2. Start the test account's OAuth flow and observe whether the application actually reuses it.
3. Check whether attacker influence survives navigation and whether messages or callback artifacts become readable.
4. Repeat with an unpredictable name and a separate browsing context as controls.

Static names, missing `frame-ancestors`, or opener references identify candidates. They do not alone prove takeover. COOP, framing restrictions, and same-origin policy can break the chain.

## 4. PKCE enforcement and downgrade

For a client expected to require PKCE, compare requests with fresh `state` values:

```http
GET /authorize?response_type=code&client_id=CLIENT&redirect_uri=CALLBACK&code_challenge=CHALLENGE&code_challenge_method=S256&state=STATE HTTP/1.1
Host: target.example
```

```http
GET /authorize?response_type=code&client_id=CLIENT&redirect_uri=CALLBACK&state=FRESH_STATE HTTP/1.1
Host: target.example
```

Use actual encoded redirect URIs and an S256 challenge derived from the test verifier. For each issued test code, compare token requests with a correct, incorrect, and omitted verifier, using a fresh code for each case. A form token request has this shape:

```http
POST /token HTTP/1.1
Host: target.example
Content-Type: application/x-www-form-urlencoded

grant_type=authorization_code&code=TEST_CODE&redirect_uri=CALLBACK&client_id=CLIENT&code_verifier=WRONG_VERIFIER
```

Compute the body length when transmitting a complete request. Preserve any required client authentication. Never reuse a consumed code as a verifier-failure control.

An issued code without a challenge is a downgrade finding only where that client/flow requires PKCE or where bypassing its binding creates an exploit. A token issued for a challenge-bound code with a wrong verifier is direct evidence. An arbitrary verifier accepted on a code with no stored challenge tests a different condition; check the intended enforcement policy rather than equating optional PKCE support with a universal bypass.

CVE-2025-4144 is a historical lead for the missing-challenge/arbitrary-verifier pattern. Verify the applicable implementation and affected revision before attaching the identifier to a finding. Discovery metadata such as `code_challenge_methods_supported` describes support, not per-client enforcement.

## 5. Framework-specific identity and route binding

### Mutable identity claims

For integrations such as django-allauth with an external IdP, determine whether the local account key is an immutable issuer-plus-subject pair or a mutable claim such as `preferred_username` or email.

1. Create two controlled IdP/local-account pairs.
2. Change a claim that the first account is allowed to edit so it matches the second test account.
3. Reauthenticate and inspect the resulting local identity.
4. Confirm that verified-email rules, issuer boundaries, and immutable subject binding do not prevent the collision.

A mutable field is a lead; prove an unauthorized account association without involving a real victim. Record provider, adapter, and installed version rather than assuming every claim-based mapping is exploitable.

### Authentication-skip regexes

For reverse proxies such as OAuth2-Proxy, determine whether exclusions are matched against a normalized path or the full request URI. Test path/query placement independently:

```text
Candidate exclusion: /public/       (unanchored match)
Control URI:         /public/example
Test URI:            /admin/secret?x=/public/example
```

An anchored expression such as `^/public/` does not match `/public/` merely appearing later in the query string. Compare the exact deployed expression and matching input. CVE-2025-54576 is a historical lead to verify against the deployed version and configuration, not a substitute for reproducing the boundary failure.

## Evidence and follow-through

Capture normal and modified requests, callback readability, code redemption result, and resulting identity. A missing `state` check is relevant when it permits session swapping or another concrete cross-session effect. Test fresh nonces and verifier state throughout. Remove test cookies, restore modified IdP claims, and revoke grants or tokens created for the proof.

Related methods include DOM source-to-sink analysis, login-CSRF self-XSS escalation, cache leakage, and token authorization checks when those primitives are observed.

## References

- https://lab.ctbb.show/research/stopping-redirects
- https://lab.ctbb.show/research/can-a-predicted-window-open-target-really-be-that-impactful
- https://lab.ctbb.show/writeups/bypassing-csp-new-relic-custom-events-cspt
- https://labs.detectify.com/writeups/account-hijacking-using-dirty-dancing-in-sign-in-oauth-flows/
- https://blog.criticalthinkingpodcast.io/p/hackernotes-ep-169-oauth-2-1-mcp-authorization-security
