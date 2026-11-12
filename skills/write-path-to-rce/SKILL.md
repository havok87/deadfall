---
name: write-path-to-rce
description: Escalate arbitrary file write into code execution -- plant malicious Jinja2/EJS/Razor/Blade templates, overwrite framework view files, inject auto-loaded helpers. Covers Django, Flask, Express, Rails, Laravel, ASP.NET MVC. Use when you have arbitrary write (path traversal, upload) but cannot execute script extensions directly, and the framework auto-loads templates or code from predictable search paths.
---

# Arbitrary File Write → Execution Through Framework Resolution

## Execution boundary

Use the agent's provided execution interfaces to implement this method in standard-library code, or use exposed browser, HTTP/DNS, socket, and file operations. Do not discover, install, or invoke host utilities or external security tools, including via subprocesses; do not call provider SDKs or capability-specific helper APIs. Target API requests and source/payload snippets describe the application being assessed. A missing named tool is not a blocker: implement its relevant logic directly. Only if an essential operation cannot be implemented with the available interfaces, identify that operation and explain what remains unverified.

A file-write primitive may reach a framework's template or code loader even when direct requests to script extensions are blocked. Establish the write location, loader behavior, and execution context before claiming escalation.

## 1. Confirm the Write Boundary

Use the application's normal upload or write request through agent-exposed HTTP operations. Submit a uniquely identifiable, harmless canary and compare the requested filename with the actual stored path using available source, file access, or application readback.

A successful upload response does not prove arbitrary-path writing. A filesystem path also does not necessarily map to the same HTTP path. Record the verified directory boundary and stop escalation if the write is unconfirmed.

## 2. Identify the Framework and Resolution Rules

Inspect available source, configuration, dependency metadata, response headers, and ordinary error responses. Treat `Server`, `X-Powered-By`, and framework-branded pages as hints rather than authoritative fingerprints.

Map the actual search directories, file extensions, user permissions, route-to-view names, caches, and reload policy. Determine whether a newly written file is loaded at all and whether an existing file would need to be replaced.

## 3. Match the Write to a Loader

| Framework family | Candidate resolution path | Conditions to verify |
|---|---|---|
| ASP.NET MVC / Razor | `Views/{controller}/{action}.cshtml`, `Views/Shared/{action}.cshtml` | Runtime compilation versus precompiled views, actual search paths, route selecting the view |
| Express with EJS/Pug | Configured `views` directory and selected view name | Template engine, caching, whether the file is interpreted as template code |
| Ruby on Rails | Configured application/autoload directories | Loader naming rules, eager loading, reload policy, and the constant actually requested |
| Laravel / Blade | `resources/views` or configured alternatives | Selected view, compilation cache, write permissions and recompilation behavior |
| Flask / Jinja2 | Configured template loader directories | Environment and sandbox settings, selected template, cache behavior |
| Django | Configured template backend and loaders | Native Django templates and Jinja2 have different capabilities; identify the actual backend |

These are candidate paths, not universal defaults or execution guarantees. Preserve the original technique: connect an attacker-influenced file write to an internal loader that interprets the resulting content with greater authority.

## 4. Verify Interpretation and Impact

Use a controlled fixture or harmless template marker to establish that the intended loader reads and interprets the written file. Trigger the normal route that selects it and correlate the result with the unique marker.

Template rendering, object introspection, and file inclusion do not by themselves prove operating-system command execution. If execution testing is in scope, demonstrate the intended boundary with a benign observable result and record the effective application identity. Use existing observation channels; do not install callback tooling or depend on a shell utility.

## 5. Evidence and Cleanup

Retain the input request, actual path, loader configuration, trigger, and correlated observation. Inspect available source or application traces for view lookup errors such as `ViewEngine`, `Could not find view`, or `template not found`; no external tracing utility is required.

Restore changed files and remove controlled markers. If caches or compilation artifacts affect the result, record their effect and any cleanup performed.

## Chain With

- **apache-confusion-attacks** — differences between HTTP routing and internal file handling.
- **race-condition-single-packet** — a temporary write window may affect loader reachability.
- **parser-differential-bypass** — validation and loader interpretation may disagree.

## References

- https://lab.ctbb.show/research/asp-net-mvc-view-engine-search-patterns
- https://lab.ctbb.show/research/write-path-traversal-to-RCE-art-department
