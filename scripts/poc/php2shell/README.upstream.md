# php2shell detection resources

FIX-013 was narrowed by the user to checking whether an HTTP(S) host may be
affected. This bundle provides `probe_host.py`, a non-exploit version probe,
and `advisories.json`, its detection criteria. Exploit scripts and a vulnerable
lab are not part of the revised requirement.

Run with DEADFALL's Python environment:

```sh
.venv/bin/python scripts/poc/php2shell/probe_host.py --target https://authorized.example/
```

The JSON result distinguishes `potentially_affected`,
`no_affected_version_detected` and `inconclusive`. It includes observed software
headers, per-advisory version matches and references. No exploit is attempted.
Banner checks cannot establish actual exploitability or rule out vendor backports.

The PHP Group CNA records for CVE-2026-109618 and CVE-2026-109619 were checked
on November 14, 2026. The criteria file retains their titles, publication and
update dates, affected branch fix thresholds and vendor-advisory URLs.
These verified records replace the previous skill's broader, unsupported
claims about session configuration and older PHP releases.

The ARTEX baseline at `b5c0bb9f330b6b42e01a03bddb5480762187a1b3`
attributes its original php2shell resources to Qi Deng (`ikow/php2shell-poc`)
under the MIT license. That license remains here. This detection probe is new
DEADFALL code, governed by DEADFALL's project license; it is not a copy of the
upstream exploit bundle or its technical writeup.
