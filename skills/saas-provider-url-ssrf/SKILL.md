---
name: saas-provider-url-ssrf
description: Test stored SSRF in configurable SaaS provider URLs, where saving an integration setting and triggering a later login, sync, or event are separate operations.
---

# SaaS Provider URL SSRF

## Execution boundary

Use the agent's provided execution interfaces to implement this method in standard-library code, or use exposed browser, HTTP/DNS, socket, and file operations. Do not discover, install, or invoke host utilities or external security tools, including via subprocesses; do not call provider SDKs or capability-specific helper APIs. Target API requests and source/payload snippets describe the application being assessed. A missing named tool is not a blocker: implement its relevant logic directly. Only if an essential operation cannot be implemented with the available interfaces, identify that operation and explain what remains unverified.

## Trace both phases

```text
STORE:   A configuration operation persists a provider URL.
TRIGGER: A later login, sync, callback, or event fetches that URL server-side.
```

Record the role required for each phase. Use a disposable integration in a test tenant, save its original settings, and select a unique callback path at an endpoint controlled for the assessment. Avoid changing production SSO or sending real provider secrets to the callback.

## 1. Find persisted URL fields

Inspect configuration forms, client-side code, or source for URL-like fields:

```text
issuer, customBaseUrl, host, baseUrl, metadataUrl, endpoint,
providerUrl, serverUrl, instanceUrl, callbackUrl, webhookUrl,
registryUrl, apiEndpoint, serviceUrl, idpUrl, samlMetadataUrl
```

Distinguish a stored configuration mutation from a transient input. Read the configuration back to confirm persistence; a success response alone may not mean it was saved.

## 2. Store a canary URL

Example bodies for the target application's actual configuration operation:

```json
{"issuer":"https://callback.example/oidc-UNIQUE"}
```

```json
{"customBaseUrl":"https://callback.example/git-UNIQUE"}
```

Keep required fields from a valid baseline. Record whether validation fetches the URL immediately or whether the fetch occurs only after the trigger.

## 3. Trigger the downstream flow

| Stored setting | Candidate trigger | Common fetch shape |
|---|---|---|
| OIDC issuer | SSO login | `{issuer}/.well-known/openid-configuration` |
| Git server base URL | OAuth code exchange | `{baseUrl}/login/oauth/access_token` |
| SAML metadata URL | Login or metadata refresh | Configured URL |
| SCIM base URL | Directory synchronization | `{baseUrl}/Users` |
| Webhook URL | Controlled test event | Configured URL |
| Databricks host | OAuth token exchange | `{host}/oidc/v1/token` |

These are candidates, not guaranteed endpoints. Derive the actual path, HTTP method, body, redirects, and credentials from the flow. Obtain fresh state, nonce, and PKCE values within the same controlled session. Some login initiators, such as `/auth/{orgId}/sso`, may be unauthenticated; test that independently of the configuration role.

## 4. Prove the server-side fetch and boundary failure

Match the unique callback to the trigger and compare a trigger with unchanged configuration. Source IP and user-agent are supporting clues, not sufficient attribution. A server-side fetch to a user-configured public provider may be intended behavior; SSRF impact requires crossing a destination, protocol, tenant, or credential boundary.

Where internal destination tests are in scope, use a controlled internal HTTP fixture and compare it to a deliberately unavailable endpoint. Loopback, link-local metadata ranges, and internal service names are destination classes to review, not a blanket target list. Timing and exception differences are leads; confirm reachability with a distinct response marker or authorized request logs.

For POST-based flows, identify exactly which body fields are attacker-controlled. A token-exchange POST does not imply arbitrary method, content type, or body control. Use synthetic credentials and record whether redirects preserve the method or forward sensitive headers.

## 5. Test authorization and restore state

Replay the same configuration operation under lower-privilege controlled roles, then verify both persisted state and trigger behavior. A 500/internal error does not prove authorization succeeded. Report the effective role at the store and trigger separately, rather than assigning a severity solely from status codes.

Restore the original integration setting, cancel queued test syncs/events, revoke synthetic credentials, and remove callback logs containing sensitive material. Record the stored field, trigger, fetch evidence, destination boundary, and cleanup result.

Related methods: `ssrf-ip-filter-bypass` for destination validation and `blind-ssrf-chains` for observable effects when response bodies are hidden.
