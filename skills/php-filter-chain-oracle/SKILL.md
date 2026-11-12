---
name: php-filter-chain-oracle
description: Test blind PHP file reads with php://filter chains and a calibrated resource-error oracle. Use when a user-controlled file path reaches PHP stream handling without returning file contents.
---

# PHP Filter Chain Oracle

## Execution boundary

Use the agent's provided execution interfaces to implement this method in standard-library code, or use exposed browser, HTTP/DNS, socket, and file operations. Do not discover, install, or invoke host utilities or external security tools, including via subprocesses; do not call provider SDKs or capability-specific helper APIs. Target API requests and source/payload snippets describe the application being assessed. A missing named tool is not a blocker: implement its relevant logic directly. Only if an essential operation cannot be implemented with the available interfaces, identify that operation and explain what remains unverified.

## Establish wrapper access

Identify a path reaching `include`, `require`, `file_get_contents`, or `readfile`. Prefer a small controlled fixture; compare its direct path, a nonexistent path, and a filtered path:

```text
/test-fixtures/oracle.txt
/test-fixtures/missing.txt
php://filter/read=convert.base64-encode/resource=/test-fixtures/oracle.txt
```

Place the selected value in the application's actual file parameter with correct URL/form encoding. Different errors suggest different handling but do not alone prove wrapper access. Returned transformed data, a precise filter error, or authorized source/runtime evidence provides stronger confirmation.

## Build and calibrate the byte oracle

The method combines three components:

1. A transformation exposes a selected source byte or a reversible encoding of it near the beginning of the stream.
2. A predicate filter such as `dechunk` changes how much output survives depending on the leading bytes.
3. Repeated expanding conversions amplify the surviving output until a bounded resource threshold changes the observable result.

Candidate filter components include `convert.iconv.UTF8.UCS-4LE`, `dechunk`, `string.rot13`, and charset conversions such as `convert.iconv.UNICODE.CP930`. Availability and conversion behavior depend on the installed PHP/iconv environment. A schematic chain is:

```text
php://filter/read=DETERMINISTIC_BYTE_SELECTION|PREDICATE|BOUNDED_EXPANSION/resource=/test-fixtures/oracle.txt
```

The capitalized stages describe operations to derive and validate; they are not literal PHP filter names. Chain order matters. Expanding before the predicate can destroy selectivity. `dechunk` interprets chunk syntax, so a simplistic “hex means 500” rule is not reliable without controlling the surrounding bytes and stream shape.

Use fixtures beginning with known hex and non-hex characters, then fixtures differing at only the chosen byte position. Establish which branch produces the resource error in this environment and verify it with repeated, interleaved controls. Increase expansion only within an agreed per-request resource bound; stop if worker availability, latency, or unrelated requests degrade. If a stable threshold cannot be reached safely, report the limitation rather than escalating exhaustion.

## Recover only a bounded canary

For each position, apply a validated reversible transformation and split the candidate alphabet using calibrated predicates. Repeat ambiguous decisions, reject contradictory results, and confirm recovered bytes against the known fixture. Keep caching, file size, warning handling, timeouts, and memory limits constant.

A consistent 200/500 difference is an oracle candidate. Confirmation requires reproducible recovery of known bytes from a file whose content is not otherwise returned. Generic conversion failures or memory errors affecting every fixture do not qualify.

Record exact chains, fixture bytes, branch polarity, error signatures, and request bounds. Remove fixture files and verify normal responses after testing.

## Reference

https://www.synacktiv.com/publications/php-filter-chains-file-read-from-error-based-oracle
