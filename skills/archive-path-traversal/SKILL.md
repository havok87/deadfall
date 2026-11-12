---
name: archive-path-traversal
description: Test ZIP/TAR extraction for path traversal, symlink and hardlink collisions, permission preservation, polyglot acceptance, and Unicode filename disagreement. Use for archive upload, import, restore, theme, or plugin extraction flows.
---

# Archive Path Traversal and Extraction

## Execution boundary

Use the agent's provided execution interfaces to implement this method in standard-library code, or use exposed browser, HTTP/DNS, socket, and file operations. Do not discover, install, or invoke host utilities or external security tools, including via subprocesses; do not call provider SDKs or capability-specific helper APIs. Target API requests and source/payload snippets describe the application being assessed. A missing named tool is not a blocker: implement its relevant logic directly. Only if an essential operation cannot be implemented with the available interfaces, identify that operation and explain what remains unverified.

Test how archive metadata becomes filesystem operations. Construct entries with standard-library archive facilities or directly constructed format bytes; preserve their names, ordering, link targets, permission fields, and extra fields exactly.

## Establish a Baseline

Upload a benign archive containing a directory and a uniquely named text file. Determine where extraction occurs, how the result is observable, and whether names, links, and modes survive. Retain a known-good archive for differential tests.

## Entry Mutations

| Technique | Entry construction | What to verify |
|---|---|---|
| Zip Slip | File name such as `../../../tmp/<unique-marker>.txt` with unique content | Whether the resolved output path escapes the extraction directory |
| Absolute path | Absolute entry name targeting an approved temporary location | Whether the extractor strips, rejects, or honors the root |
| Symlink read | A link entry whose target is an approved canary outside the extraction root | Whether a later application read follows the link |
| Symlink collision | First create a link named `config.txt`, then a regular-file entry with the same name | Whether entry ordering causes the write to follow the link |
| Hardlink collision | A hardlink entry followed by a write to the linked name | Whether the write changes the linked file outside the intended destination |
| Permission preservation | Controlled entry with setuid/setgid and ownership metadata | Whether extraction retains those bits and ownership; actual privilege impact also requires a usable execution path |
| Polyglot | A valid archive with another format's leading signature, such as `GIF89a` before ZIP bytes | Whether upload validation and the downstream extractor disagree |
| Unicode path disagreement | ZIP local/central header filename differs from the Unicode Path extra-field filename | Which name each validator and extractor uses |

Test one mutation at a time. For duplicate entries, maintain their order and inspect the serialized archive rather than trusting a builder that deduplicates names.

## Iterative Construction

1. Inspect the baseline archive's entry metadata without extracting untrusted paths.
2. Rebuild a copy with one selected mutation.
3. Check the actual entry names, ordering, extra fields, link types, and payload bytes.
4. Submit the copy to the target extraction flow.
5. Read back the unique canary or inspect the resulting filesystem behavior.
6. Repeat with the next mechanism; failure of traversal does not establish that links or permission handling are safe.

When unpacking a baseline locally, enforce a destination boundary and reject escaping links. The vulnerable extraction behavior belongs in the target test, not the local preparation step.

## Validation and Impact

- Acceptance of an archive is not proof of path escape. Demonstrate the resulting read, write, link resolution, or preserved permission.
- Prefer approved temporary canaries for initial validation. Confirm scope before targeting any other write location.
- If a file is written but never interpreted, describe the write primitive accurately. Follow the consuming application path before claiming execution.
- Remove test files and links after validation.

See [vulnerable extraction examples](references/vulnerable-code.md) for language-specific source review and containment checks.
