---
name: php2shell
description: "Screen an authorized HTTP(S) host for PHP versions associated with CVE-2026-109618 and CVE-2026-109619 using a non-exploit HTTP header probe. Report potentially affected, no affected version detected, or inconclusive with evidence."
---

# PHP host vulnerability screening

Use this skill when the task needs to check an authorized host for the two
PHP advisories. The supported workflow is detection only. It sends one ordinary
GET to the supplied URL and reads response headers. It does not follow redirects,
upload files, trigger memory corruption, execute commands on the host or require
a vulnerable lab.

## Run the probe

Use `probe_host.py` under `poc/php2shell/` in the **Repository script resources**
directory returned when this skill loads. Use the Python interpreter from the
DEADFALL environment, which includes `httpx`. Keep the ordinary task scope and
tool approval controls in force.

From a source checkout, for example:

```sh
.venv/bin/python scripts/poc/php2shell/probe_host.py \
  --target https://authorized.example/ --timeout 10
```

From an installed wheel, obtain the absolute resource path before running:

```sh
python -c 'from deadfall.resources.paths import script_dir; print(script_dir() / "poc/php2shell/probe_host.py")'
```

Use an existing application URL known to be served by PHP when available.
The root URL may be handled by a reverse proxy or static frontend. Do not guess
phpinfo paths or use exploit requests to compensate for a hidden banner.
An observed redirect requires a separately scoped request to its destination.
The probe honors standard proxy and CA environment settings and validates TLS.

## Interpret the JSON result

- `potentially_affected`: a reported PHP version matches an affected range.
  Confirm the deployed package and vendor backport status with the operator;
  a remote banner alone does not prove exploitability.
- `no_affected_version_detected`: disclosed versions meet the recorded fix
  thresholds for these two advisories. This does not certify the host as secure.
- `inconclusive`: no complete version was disclosed, the branch is outside
  the verified ranges, or the request failed. Do not report the host as clean.

Retain the target, HTTP status, software-header evidence, version matches and
advisory references. The probe always reports `exploitability: not_tested`.
If storing the assessment as a fact, use `source: tool_output` and
`confidence: inferred`. Raw server header observations use
`source: target_response`. Do not use banner screening alone to prove an
exploitation goal or promote a finding to verified.

## Detection criteria and companion files

`advisories.json` records PHP Group CNA version ranges checked on November 14,
2026, with the source URLs and record dates. Older/EOL or unknown branches are
inconclusive rather than automatically treated as unaffected. Vendor backports
can retain version numbers below an upstream fix threshold.

- `probe_host.py`: supported host probe
- `advisories.json`: sourced detection thresholds
- `docs/ANALYSIS.md`: interpretation and operator follow-up
- `README.upstream.md`: provenance and revised scope
- `LICENSE`: retained upstream MIT license

The original exploit scripts and vulnerable lab are outside the user's revised
FIX-013 scope. No supported instruction depends on those absent files.
