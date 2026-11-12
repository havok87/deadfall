---
name: blind-ssrf-chains
description: "Assess blind SSRF constraints and demonstrate impact through controlled internal service canaries, protocol-level requests, and cloud metadata access. Use when SSRF is confirmed but response bodies are unavailable and a bounded proof of internal access or a chained action is needed."
---
# Blind SSRF Chains

## Execution boundary

Use the agent's provided execution interfaces to implement this method in standard-library code, or use exposed browser, HTTP/DNS, socket, and file operations. Do not discover, install, or invoke host utilities or external security tools, including via subprocesses; do not call provider SDKs or capability-specific helper APIs. Target API requests and source/payload snippets describe the application being assessed. A missing named tool is not a blocker: implement its relevant logic directly. Only if an essential operation cannot be implemented with the available interfaces, identify that operation and explain what remains unverified.

Start with the capabilities of the fetch primitive, then select a chain whose prerequisites are actually met. A callback confirms a request; internal access, command execution, and data disclosure each require their own evidence.

## Controlled Infrastructure and Scope

Use an existing, authorized destination whose request records are available. Give each test a unique path or hostname token, and distinguish DNS resolution from a completed HTTP request. Do not assume a callback provider, cloud account, deployment tool, or resource-provisioning capability.

For a redirect or custom-content chain, specify the required response exactly. A redirect fixture can return:

```http
HTTP/1.1 302 Found
Location: https://controlled.example/next?case=unique-token
Content-Length: 0
Cache-Control: no-store

```

Use only destinations in scope. A `NoSuchBucket` or `BlobNotFound` response is evidence of a missing resource, not permission to claim it. A dangling-resource chain requires an independently authorized resource and a verified ownership boundary. S3 website redirect metadata and REST object responses have different behavior; inspect the actual response rather than assuming a redirect will occur.

Record any test objects, callbacks, redirects, jobs, or containers created and remove them afterward. Do not change internal service configuration merely to strengthen an already sufficient proof.

## Constraint Assessment

Map each property before choosing a chain:

| Constraint | Effect | Candidate path |
|---|---|---|
| HTTPS only | Excludes raw TCP services and standard HTTP metadata endpoints | HTTPS internal services with a usable trust configuration |
| No Gopher or other raw protocol | Cannot directly send Redis RESP or FastCGI records | HTTP service endpoints |
| Fixed/default port | Excludes arbitrary service-port selection | Services on the allowed port |
| No query parameters | Excludes query-dependent canaries | Path-only endpoints such as Docker `/containers/json` |
| No redirects | Excludes redirect-based destination changes | Direct requests only |
| Fixed method/body | Excludes endpoints requiring another method or body | Endpoints compatible with the exact request shape |
| No response or timing oracle | Prevents response-based fingerprinting | A secondary callback or authorized server-side logs |
| Restricted headers | May block authentication or metadata token flows | Endpoints that accept the available headers |

Also record DNS resolution timing, IP checks, hostname checks, TLS validation, redirect revalidation, credentials forwarded, and retry behavior. Standard AWS IMDSv1 and IMDSv2 use HTTP; IMDSv2 additionally requires a token request and token header. Do not invent an HTTPS metadata alternative.

If no viable chain fits, report the confirmed primitive and its limits. DNS rebinding or self-referencing requests are possibilities only if their actual resolver, validation, and routing prerequisites are present.

## Canary Principle

A blind chain can be proved by a second request:

```text
controlled test request -> vulnerable fetch -> internal service
                       -> unique controlled callback
```

First confirm the basic fetch with a unique direct destination such as `https://controlled.example/ssrf/base-1`. Then use a different token for the internal-service canary. Correlate timestamps and request details, and compare with a control that does not invoke the internal feature. The direct fetch must not explain the secondary callback.

## Blind Fingerprinting

Compare only approved internal hosts and ports. Establish positive and negative controls before interpreting:

- Response status or body-size changes from the fetch endpoint.
- Repeated timing differences, including connection, read, and overall timeout behavior.
- Distinct connection-refused, TLS, protocol, or parser errors.
- Service logs or a secondary outbound request where available.

A fast error can mean a closed port; a slow response can mean a live but unresponsive service. Neither timing nor a one-byte difference alone identifies a service. Keep samples sequential and bounded.

## Service Selection and Proof Requirements

| Service | Candidate request or protocol | Prerequisites and evidence |
|---|---|---|
| Redis | RESP on the configured port, often 6379 | Raw protocol support, reachable service, authentication/ACL constraints; a harmless marker operation or service log proves command handling |
| Docker API | `GET /containers/json` on the configured API port | API reachable and authorization absent or already authorized; a list response is disclosure, not execution |
| Consul/etcd | Service metadata or a test KV entry | Access controls and method/body support; a controlled health-check callback may establish a chained action |
| Jenkins | Version-dependent URL-fetch or Groovy compilation feature | Reachability alone is insufficient; establish authentication, endpoint availability, and whether dependency resolution is enabled |
| Elasticsearch | A bounded query against a test index | Response visibility or server logs; never infer disclosure from status alone |
| FastCGI | Binary FastCGI records | Raw bytes, reachable worker, valid script path and applicable PHP configuration |
| Solr | Distributed query with a controlled shard URL | Known core/collection, distributed queries enabled, shard allowlist permitting destination |
| Jira/Confluence | A verified URL-fetching feature | Exact version, authentication, and feature-specific prerequisites |

Do not use shutdown, global flush, destructive write, or production job execution as a canary.

## Example: HTTP Canary Chain

1. Confirm the vulnerable parameter's encoding with the direct controlled callback.
2. Compare the normal request with one to a known, approved internal endpoint. For example:

```http
GET /fetch?url=http%3A%2F%2F127.0.0.1%3A8080%2FcrumbIssuer%2Fapi%2Fjson HTTP/1.1
Host: target.example

```

This is a Jenkins candidate, not a definitive fingerprint. A 200 from the outer endpoint may be its own wrapper response.

3. If a known Solr test core permits distributed queries, the internal request could be:

```http
GET /solr/testcore/select?q=*%3A*&rows=0&distrib=true&shards=https%3A%2F%2Fcontrolled.example%2Fsolr%2Fcase-2 HTTP/1.1
Host: internal-solr.example:8983

```

Encode the complete internal URL as one value when nesting it in the outer fetch parameter. Preserve `&` as part of the internal query rather than accidentally turning it into outer parameters. Core administration status endpoints do not automatically make `shards` requests.

4. Confirm the unique secondary request and compare with the same query without `shards`. Stop if the service rejects the shard URL or if the feature is out of scope.

## Raw-Protocol Chains Without Payload Generators

A Gopher-style URL can carry bytes to a TCP service when the fetch implementation supports it. Verify how many percent-decoding passes occur and whether a selector prefix or terminator is added. Do not assume a generic URL works with every fetcher.

A harmless Redis RESP command is represented by these bytes:

```text
*2\r\n$4\r\nECHO\r\n$12\r\nssrf-proof-1\r\n
```

A corresponding candidate URL is:

```text
gopher://internal-redis.example:6379/_%2A2%0D%0A%244%0D%0AECHO%0D%0A%2412%0D%0Assrf-proof-1%0D%0A
```

This ECHO does not create a callback. A completely blind primitive still needs authorized service logs or another observable effect to prove processing. Do not claim command execution based on an accepted outer URL.

**Redis write-to-execution chain:** In an isolated authorized fixture, assess whether the available Redis identity can alter persistence settings, write a chosen location, and trigger a save, and whether another process consumes that file as executable configuration. A cron-write claim additionally requires a valid cron file and scheduler permissions; Redis file formatting, filesystem restrictions, and ACLs can break the chain. Use a reversible marker destination and restore configuration. Avoid global data deletion.

**Queue injection chain:** A Redis-backed job system, including some GitLab/Resque designs, needs the exact queue key, serialization format, allowed job class, arguments, and active worker behavior. Access to Redis alone does not establish that arbitrary serialized data executes. Prove a harmless, authorized test job and remove it afterward.

**FastCGI chain:** Encode FastCGI version-1 records with request ID, content length, and padding. The request needs `BEGIN_REQUEST` for the responder role, name/value-encoded `PARAMS` (including a valid `SCRIPT_FILENAME` and request method), an empty `PARAMS` terminator, `STDIN` body records, and an empty `STDIN` terminator. PHP execution via `PHP_VALUE`/`auto_prepend_file=php://input` additionally depends on the worker accepting those settings and input as code. Prove only a harmless marker in a disposable fixture; ordinary HTTP bytes are not a FastCGI request.

## Cloud Metadata

Reachability of `169.254.169.254` does not prove credential disclosure. For AWS, `/latest/meta-data/` is a low-impact reachability candidate where authorized. Access to `/latest/meta-data/iam/security-credentials/` requires further scope and response visibility. IMDSv2 requires `PUT /latest/api/token` with `X-aws-ec2-metadata-token-ttl-seconds`, followed by a request with `X-aws-ec2-metadata-token`; a GET-only/header-fixed primitive cannot complete that flow. Other platforms have their own headers and routes.

If the response is hidden, document reachability or authorized server-side evidence without claiming to have obtained credentials. Do not use any credentials for a further pivot without authorization for that action.

## Reporting and Cleanup

Preserve the outer request, decoded internal request, unique canary token, observations, controls, and exact demonstrated impact. Distinguish a confirmed request from an inferred service and an executed action. Record blocked chain prerequisites and remove all temporary state; verify the baseline service still behaves normally.

## Chain With

- `ssrf-ip-filter-bypass` — destination validation and IP interpretation.
- `ssrf-redirect-loop` — redirect and error behavior that may expose otherwise hidden responses.
