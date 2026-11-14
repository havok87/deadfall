#!/usr/bin/env python3
"""Non-exploit PHP advisory screening using one HTTP response's headers."""

from __future__ import annotations

import argparse
import asyncio
import json
import math
import re
from pathlib import Path
from urllib.parse import urlsplit, urlunsplit

import httpx

ADVISORIES = Path(__file__).with_name("advisories.json")
VERSION = re.compile(
    r"\bPHP/(\d{1,3}\.\d{1,3}\.\d{1,3}"
    r"(?:(?:alpha|beta|RC|dev)\d*|[-+~][A-Za-z0-9.+~_-]{1,80})?)(?![\w.+~-])",
    re.IGNORECASE,
)
PRERELEASE = re.compile(r"(?:alpha|beta|rc|dev)\d*(?:$|[-+~.])", re.IGNORECASE)
LIMITATION = (
    "HTTP banners are untrusted and may omit versions, describe another backend, "
    "or retain an older version after a vendor backport. This is version screening, "
    "not proof of exploitability or a clean bill of health."
)


def load_advisories():
    return json.loads(ADVISORIES.read_text(encoding="utf-8"))


def target_url(value):
    if not isinstance(value, str) or any(ord(c) <= 32 or ord(c) == 127 for c in value) or "\\" in value:
        raise ValueError("target must be an HTTP(S) URL without whitespace or control characters")
    parsed = urlsplit(value)
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        raise ValueError("target must be an absolute http:// or https:// URL")
    if parsed.username is not None or parsed.password is not None:
        raise ValueError("credentials in target URLs are not supported")
    if parsed.port == 0:
        raise ValueError("target port must be between 1 and 65535")
    return urlunsplit((parsed.scheme, parsed.netloc, parsed.path or "/", parsed.query, ""))


def version_match(version, advisory):
    release = re.match(r"^(\d+)\.(\d+)\.(\d+)", version)
    number = tuple(map(int, release.groups()))
    branch = ".".join(map(str, number[:2]))
    fixed = advisory["fixed_versions"].get(branch)
    if fixed is None:
        return {
            "cve": advisory["id"],
            "version": version,
            "match": "unknown",
            "reason": "Version branch is outside the verified advisory ranges; do not infer unaffected.",
        }
    minimum = tuple(map(int, fixed.split(".")))
    prerelease = bool(PRERELEASE.search(version[release.end() :]))
    affected = number < minimum or (number == minimum and prerelease)
    return {
        "cve": advisory["id"],
        "version": version,
        "match": "affected_version" if affected else "at_or_above_fixed_version",
        "fixed_version": fixed,
        "vendor_advisory": advisory["vendor_advisory"],
    }


def assess_headers(headers, data=None):
    data = data or load_advisories()
    # Only explicit PHP product tokens in software headers count as version evidence.
    # Do not scrape arbitrary page text, cookies, phpinfo endpoints or application paths.
    evidence = []
    versions = set()
    php_detected = False
    truncated = False
    for name in ("x-powered-by", "server"):
        values = headers.get_list(name)
        truncated |= len(values) > 8
        for value in values[:8]:
            value_truncated = len(value) > 2048
            truncated |= value_truncated
            value = value[:2048]
            if not re.search(r"\bPHP(?:/|\b)", value, re.IGNORECASE):
                continue
            php_detected = True
            found = [] if value_truncated else VERSION.findall(value)
            versions.update(found)
            evidence.append({"header": name, "value": value, "versions": found})
    matches = [version_match(version, advisory) for version in sorted(versions) for advisory in data["advisories"]]
    states = {match["match"] for match in matches}
    if "affected_version" in states:
        assessment = "potentially_affected"
        reason = "At least one reported PHP version falls in a vendor-listed affected range."
    elif matches and states == {"at_or_above_fixed_version"} and not truncated:
        assessment = "no_affected_version_detected"
        reason = "Reported PHP versions meet the recorded fixes for these two advisories."
    else:
        assessment = "inconclusive"
        if truncated:
            reason = "Software header evidence exceeded the processing cap."
        elif matches:
            reason = "The reported version branch is outside the verified advisory ranges."
        else:
            reason = "No complete PHP version was disclosed in the response headers."
    return {
        "schema_version": 1,
        "assessment": assessment,
        "reason": reason,
        "php_detected": php_detected,
        "php_versions": sorted(versions),
        "matches": matches,
        "evidence": evidence,
        "evidence_truncated": truncated,
        "criteria_checked_on": data["checked_on"],
        "criteria_sources": [advisory["source"] for advisory in data["advisories"]],
        "exploitability": "not_tested",
        "limitation": LIMITATION,
    }


async def probe_target(target, timeout=10.0, *, transport=None):
    target = target_url(target)
    if not math.isfinite(timeout) or not 0 < timeout <= 60:
        raise ValueError("timeout must be greater than 0 and no more than 60 seconds")
    result = assess_headers(httpx.Headers())
    result.update(target=target, method="GET", http_status=None, redirect_followed=False)
    try:
        # The outer deadline also bounds a peer that trickles response headers.
        # Standard HTTP(S)_PROXY, NO_PROXY and SSL_CERT_FILE settings remain usable.
        async with asyncio.timeout(timeout):
            async with httpx.AsyncClient(
                timeout=timeout, follow_redirects=False, transport=transport, trust_env=transport is None
            ) as client:
                async with client.stream(
                    "GET", target, headers={"User-Agent": "DEADFALL-PHP-Version-Probe/1", "Accept": "*/*"}
                ) as response:
                    result.update(assess_headers(response.headers))
                    result["http_status"] = response.status_code
                    result["redirect_received"] = response.is_redirect
                    # Intentionally close without reading or retaining the body.
    except (httpx.HTTPError, OSError, TimeoutError) as exc:
        result.update(
            assessment="inconclusive",
            reason="The HTTP request did not complete; no vulnerability conclusion is available.",
            error=type(exc).__name__,
        )
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--target", required=True, help="One authorized HTTP(S) URL; redirects are not followed")
    parser.add_argument(
        "--timeout", type=float, default=10.0, help="Total request deadline in seconds (default 10, max 60)"
    )
    args = parser.parse_args()
    try:
        result = asyncio.run(probe_target(args.target, args.timeout))
    except (ValueError, httpx.InvalidURL) as exc:
        parser.error(str(exc))
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()
