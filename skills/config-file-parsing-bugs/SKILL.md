---
name: config-file-parsing-bugs
description: "Exploit config file parser vulnerabilities: line length truncation, duplicate section overwrites, encoding differentials, and fgets()-based C parser bugs. Use when target processes INI/YAML/TOML/properties files, PAM configs, syslog, or any fgets()-based config parser."
---

# Config File Parsing Bugs

## Execution boundary

Use the agent's provided execution interfaces to implement this method in standard-library code, or use exposed browser, HTTP/DNS, socket, and file operations. Do not discover, install, or invoke host utilities or external security tools, including via subprocesses; do not call provider SDKs or capability-specific helper APIs. Target API requests and source/payload snippets describe the application being assessed. A missing named tool is not a blocker: implement its relevant logic directly. Only if an essential operation cannot be implemented with the available interfaces, identify that operation and explain what remains unverified.

Config file parsers can truncate, reject, or overwrite values depending on their implementation and configuration. Compare the values accepted by the validator with those consumed by the application before treating a parsing difference as a security bug.

## Attack Surface

Config file parsers are vulnerable when:
1. **Attacker can inject content** into a config file (admin panel, API, SSRF, file write)
2. **Parser has quirks** that differ from what the consumer expects
3. **Security decisions** depend on parsed values

## Techniques

### 1. Line Length Truncation

A fixed-size `fgets()` call reads at most buffer size minus one bytes. If a logical line is longer, unread bytes remain for the next call. Check whether the parser rejects the overlong line, joins fragments, or mistakenly treats a fragment as a new record.

**Candidate example:** Some inih configurations use `INI_MAX_LINE = 200`; verify the actual build and its overlong-line handling. The sketch below illustrates the boundary to investigate, not a guaranteed bypass.

```ini
[section]
key = AAAA...(195 bytes padding)...\nadmin = true

; Parser sees:
; Line 1 (200 bytes): "key = AAAA...(truncated)"
; Line 2 (remainder): "admin = true"   <-- parsed as legitimate entry
```

**PAM pam_group:** Inspect the deployed buffer limit and handling of remaining line fragments before assuming the same pattern applies.

**Legacy syslog:** Compare message-length limits, truncation, and newline escaping across the sender, receiver, and log viewer; a size limit alone does not establish log injection.

**Detection in source code:**
```c
// VULNERABLE: fixed-size fgets with no overflow check
char line[200];
while (fgets(line, sizeof(line), fp) != NULL) {
    parse_line(line);
}
```

### 2. Duplicate Section/Key Overwrite

| Parser | Behavior |
|--------|----------|
| Python `configparser` | Strict parsing rejects duplicates within one source; non-strict or layered loading can overwrite values |
| PHP `parse_ini_file()` | Last key wins within section |
| inih (C) | Application callback determines how duplicate entries are stored |
| Java `Properties.load()` | Last key wins |
| TOML spec | Duplicate keys are errors (but some parsers silently accept) |
| YAML | Mapping keys should be unique; duplicate handling varies by parser and settings |

```ini
; Original:
[database]
host = secure-db.internal

; Attacker appends:
[database]
host = attacker-db.evil.com
; Result: app connects to attacker-db.evil.com
```

### 3. PHP parse_ini_file() Quirks

```ini
; INI_SCANNER_NORMAL treats unquoted ; as comment start
password = s3cret;drop_this
; Parsed value: "s3cret"  (everything after ; silently dropped)
```

`INI_SCANNER_NORMAL` interprets `true/false/null/none` as types -- potential type juggling if app uses loose comparison.

### 4. Whitespace and Encoding Differentials

**Line endings:** `\r\n` vs `\n` -- Linux parser may include `\r` in the value.

**Unicode whitespace:** U+00A0 (non-breaking space), U+200B (zero-width space) -- some parsers treat as part of the value, others as whitespace.

**YAML tabs:** YAML forbids tabs for indentation but some parsers accept them. Tab width differences can change nesting level.

### 5. Environment Variable Interpolation

```ini
; systemd: Environment="SECRET=%H-secret"  ; %H expands to hostname
; Docker .env: DB_URL=postgres://${DB_HOST}:5432/app
; Shell: source /etc/default/myapp
```

If an attacker can influence a variable that the actual loader expands, compare the expanded value with what was validated. Reading cloud metadata does not by itself grant control of process environment variables.

## Detection Checklist

1. Identify all config file parsers in the codebase
2. Inspect C parser source for `fgets`, `MAX_LINE`, and buffer-length constants; trace the associated error paths
3. Check if overlong line errors are handled or silently ignored
4. Test duplicate section/key behavior empirically
5. Identify injection vectors: can attacker influence config file content?
6. Verify: does a security decision depend on a parsed config value?

## Related Skills

- **parser-differential-bypass** -- Parsing differentials between processing layers
- **insecure-defaults** -- When config defaults are insecure
- **write-path-to-rce** -- When config injection enables arbitrary file write
- **apache-confusion-attacks** -- Apache httpd config parsing ambiguities
