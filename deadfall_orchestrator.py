#!/usr/bin/env python3
"""
ARTEX Orchestrator — parses httpx + nuclei output, tiers targets,
and creates ARTEX tasks programmatically via the REST API.

Usage:
    # 1. Run pre-processing
    httpx -l subdomains.txt -sc -title -tech-detect -follow-redirects -o alive.jsonl -json
    cat alive.jsonl | jq -r '.url' > alive.txt
    nuclei -l alive.txt -t technologies/ -t exposures/ -o nuclei_findings.txt

    # 2. Run orchestrator (root domains auto-detected from httpx)
    python3 artex_orchestrator.py \
        --artex-url http://localhost:1337 \
        --httpx-file alive.jsonl \
        --nuclei-file nuclei_findings.txt \
        --company "Target Corp"
"""

import argparse
import json
import logging
import re
import sys
import time
from dataclasses import dataclass, field
from enum import IntEnum
from pathlib import Path
from typing import Optional
from urllib.parse import urlparse

import requests

try:
    import tldextract  # pip install tldextract — handles .co.uk etc.
    def _extract_root_domain(hostname: str) -> str:
        ext = tldextract.extract(hostname)
        if ext.domain and ext.suffix:
            return f"{ext.domain}.{ext.suffix}"
        return hostname
except ImportError:
    def _extract_root_domain(hostname: str) -> str:
        """Fallback: take the last two labels (won't handle .co.uk)."""
        parts = hostname.rstrip(".").split(".")
        if len(parts) >= 2:
            return ".".join(parts[-2:])
        return hostname


def extract_root_domains(targets: dict[str, "Target"]) -> list[str]:
    """Derive unique root domains from parsed httpx hostnames."""
    roots: set[str] = set()
    for host in targets:
        roots.add(_extract_root_domain(host))
    return sorted(roots)

# ---------------------------------------------------------------------------
# Logging
# ---------------------------------------------------------------------------
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(message)s",
    datefmt="%H:%M:%S",
)
log = logging.getLogger("artex-orchestrator")

# ---------------------------------------------------------------------------
# Data models
# ---------------------------------------------------------------------------

class Tier(IntEnum):
    HIGH = 1    # Deep individual tasks — login portals, APIs, admin panels
    MEDIUM = 2  # Grouped 10-20 per task — CMS, dashboards, known stacks
    LOW = 3     # Broad sweep 50+ per task — static, CDN, parked, default


@dataclass
class Target:
    """Single subdomain with enrichment from httpx + nuclei."""
    url: str
    host: str
    status_code: int = 0
    title: str = ""
    tech: list[str] = field(default_factory=list)
    content_length: int = 0
    # Nuclei findings
    nuclei_ids: list[str] = field(default_factory=list)
    nuclei_severities: list[str] = field(default_factory=list)
    nuclei_tags: list[str] = field(default_factory=list)
    # Computed
    tier: Tier = Tier.LOW
    tier_reasons: list[str] = field(default_factory=list)


# ---------------------------------------------------------------------------
# Parsers
# ---------------------------------------------------------------------------

def parse_httpx(path: Path) -> dict[str, Target]:
    """Parse httpx JSONL output into {host: Target}."""
    targets: dict[str, Target] = {}
    with open(path) as f:
        for line_num, line in enumerate(f, 1):
            line = line.strip()
            if not line:
                continue
            try:
                rec = json.loads(line)
            except json.JSONDecodeError as e:
                log.warning("httpx line %d: bad JSON — %s", line_num, e)
                continue

            url = rec.get("url", "")
            host = rec.get("host", urlparse(url).hostname or "")
            if not host:
                continue

            tech_list = []
            tech_raw = rec.get("tech", [])
            if isinstance(tech_raw, list):
                tech_list = [str(t) for t in tech_raw]
            elif isinstance(tech_raw, str):
                tech_list = [tech_raw]

            t = Target(
                url=url,
                host=host,
                status_code=rec.get("status_code", rec.get("status-code", 0)),
                title=rec.get("title", ""),
                tech=tech_list,
                content_length=rec.get("content_length", rec.get("content-length", 0)),
            )
            targets[host] = t

    log.info("httpx: parsed %d alive hosts from %s", len(targets), path)
    return targets


def parse_nuclei(path: Path, targets: dict[str, Target]) -> None:
    """
    Enrich targets with nuclei findings.

    Nuclei default output format (non-JSON):
        [template-id] [protocol] [severity] host [extra-info]
    Example:
        [tech-detect:nginx] [http] [info] https://app.target.com
        [exposed-panels:grafana] [http] [medium] https://grafana.target.com
    """
    nuclei_re = re.compile(
        r"^\[(?P<template>[^\]]+)\]\s+"
        r"\[(?P<proto>[^\]]+)\]\s+"
        r"\[(?P<severity>[^\]]+)\]\s+"
        r"(?P<host>\S+)"
    )
    finding_count = 0

    with open(path) as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            m = nuclei_re.match(line)
            if not m:
                # Try JSON format
                try:
                    rec = json.loads(line)
                    template_id = rec.get("template-id", rec.get("templateID", ""))
                    severity = rec.get("info", {}).get("severity", "info")
                    tags = rec.get("info", {}).get("tags", [])
                    host_url = rec.get("host", rec.get("matched-at", ""))
                    hostname = urlparse(host_url).hostname or host_url
                except (json.JSONDecodeError, AttributeError):
                    continue
            else:
                template_id = m.group("template")
                severity = m.group("severity")
                host_url = m.group("host")
                hostname = urlparse(host_url).hostname or host_url
                tags = []

            if hostname in targets:
                t = targets[hostname]
                t.nuclei_ids.append(template_id)
                t.nuclei_severities.append(severity.lower())
                if tags:
                    t.nuclei_tags.extend(tags if isinstance(tags, list) else [tags])
                finding_count += 1

    log.info("nuclei: matched %d findings to known hosts from %s", finding_count, path)


# ---------------------------------------------------------------------------
# Tiering engine
# ---------------------------------------------------------------------------

# Patterns that signal high-value targets (Tier 1)
HIGH_VALUE_TITLE_PATTERNS = re.compile(
    r"(?i)(login|sign.?in|auth|admin|dashboard|portal|console|panel|"
    r"jenkins|grafana|kibana|gitlab|jira|confluence|sonarqube|"
    r"swagger|api.?doc|graphql|phpmyadmin|webmin|"
    r"forgot.?password|reset.?password|register|signup|"
    r"owa|outlook|exchange|vpn|remote.?access|citrix|"
    r"management|control|internal)"
)

HIGH_VALUE_TECH = {
    "tomcat", "jboss", "weblogic", "websphere",
    "spring", "django", "rails", "laravel", "express",
    "graphql", "swagger", "openapi",
    "jenkins", "gitlab", "gitea", "gogs",
    "grafana", "kibana", "elasticsearch", "prometheus",
    "phpmyadmin", "adminer", "pgadmin",
    "wordpress", "drupal", "joomla",
    "asp.net", "iis",
    "kubernetes", "docker", "portainer",
}

MEDIUM_VALUE_TECH = {
    "nginx", "apache", "caddy", "litespeed",
    "php", "node.js", "python", "ruby",
    "mysql", "postgresql", "mongodb", "redis",
    "react", "angular", "vue.js", "next.js",
    "bootstrap", "jquery",
    "cloudflare", "aws", "azure", "gcp",
}

# Nuclei severities that bump a target
CRITICAL_SEVERITIES = {"critical", "high"}
MEDIUM_SEVERITIES = {"medium"}


def tier_target(t: Target) -> None:
    """Assign a tier to one target based on all enrichment data."""
    reasons: list[str] = []

    # --- Tier 1 signals ---

    # Nuclei found critical/high severity findings
    if any(s in CRITICAL_SEVERITIES for s in t.nuclei_severities):
        reasons.append("nuclei:critical/high finding")

    # Title matches high-value patterns
    if t.title and HIGH_VALUE_TITLE_PATTERNS.search(t.title):
        reasons.append(f"title:{t.title[:60]}")

    # Tech stack contains high-value components
    high_tech_hits = [
        tech for tech in t.tech
        if any(hv in tech.lower() for hv in HIGH_VALUE_TECH)
    ]
    if high_tech_hits:
        reasons.append(f"tech:{','.join(high_tech_hits[:3])}")

    # Exposed panels or sensitive templates from nuclei
    exposed = [
        tid for tid in t.nuclei_ids
        if any(kw in tid.lower() for kw in
               ("exposed", "panel", "login", "default-login", "admin",
                "cve-", "unauth", "rce", "sqli", "xss", "ssrf", "lfi"))
    ]
    if exposed:
        reasons.append(f"nuclei:{','.join(exposed[:3])}")

    if reasons:
        t.tier = Tier.HIGH
        t.tier_reasons = reasons
        return

    # --- Tier 2 signals ---
    medium_reasons: list[str] = []

    # Nuclei medium-severity findings
    if any(s in MEDIUM_SEVERITIES for s in t.nuclei_severities):
        medium_reasons.append("nuclei:medium finding")

    # Known application tech (not just infrastructure)
    medium_tech = [
        tech for tech in t.tech
        if any(mv in tech.lower() for mv in MEDIUM_VALUE_TECH)
    ]
    if medium_tech and len(medium_tech) >= 2:
        medium_reasons.append(f"tech-stack:{','.join(medium_tech[:3])}")

    # Non-trivial page (has a title and reasonable content length)
    if t.title and t.content_length > 5000:
        medium_reasons.append("non-trivial content")

    # Dynamic status codes (redirects to login, 401/403 indicating auth)
    if t.status_code in (401, 403):
        medium_reasons.append(f"auth-required:HTTP {t.status_code}")

    if medium_reasons:
        t.tier = Tier.MEDIUM
        t.tier_reasons = medium_reasons
        return

    # --- Tier 3: everything else ---
    t.tier = Tier.LOW
    t.tier_reasons = ["static/default/uninteresting"]


def apply_tiering(targets: dict[str, Target]) -> dict[Tier, list[Target]]:
    """Classify all targets and return grouped by tier."""
    for t in targets.values():
        tier_target(t)

    grouped: dict[Tier, list[Target]] = {Tier.HIGH: [], Tier.MEDIUM: [], Tier.LOW: []}
    for t in targets.values():
        grouped[t.tier].append(t)

    for tier in Tier:
        log.info("Tier %d: %d targets", tier.value, len(grouped[tier]))

    return grouped


# ---------------------------------------------------------------------------
# ARTEX API client
# ---------------------------------------------------------------------------

class ArtexClient:
    """Thin wrapper around the DEADFALL REST API."""

    def __init__(self, base_url: str, password: str, timeout: int = 30):
        self.base_url = base_url.rstrip("/")
        self.session = requests.Session()
        self.session.timeout = timeout
        self.token: Optional[str] = None
        self._password = password

    def login(self) -> None:
        """Authenticate and store JWT token."""
        resp = self.session.post(
            f"{self.base_url}/api/auth/login",
            json={"password": self._password},
        )
        resp.raise_for_status()
        data = resp.json()
        self.token = data.get("token", "")
        if not self.token:
            raise RuntimeError("Login succeeded but no token returned")
        self.session.headers["Authorization"] = f"Bearer {self.token}"
        log.info("Authenticated to DEADFALL at %s", self.base_url)

    def _api(self, method: str, path: str, **kwargs) -> dict:
        """Generic API call with error handling."""
        url = f"{self.base_url}{path}"
        resp = self.session.request(method, url, **kwargs)
        if resp.status_code == 401:
            log.warning("Token expired, re-authenticating...")
            self.login()
            resp = self.session.request(method, url, **kwargs)
        resp.raise_for_status()
        try:
            return resp.json()
        except (json.JSONDecodeError, ValueError):
            return {}

    # --- Companies ---

    def list_companies(self) -> list[dict]:
        # GET /api/companies returns a bare list, not {"companies": [...]}.
        result = self._api("GET", "/api/companies")
        return result if isinstance(result, list) else result.get("companies", [])

    def create_company(self, name: str, scope: list[dict]) -> dict:
        """
        Create a company with initial scope entries.
        scope: [{"kind": "domain", "value": "target.com"}, ...]
        """
        return self._api("POST", "/api/companies", json={
            "name": name,
            "scope": scope,
        })

    def get_or_create_company(self, name: str, domains: list[str]) -> int:
        """Find existing company by name or create with domain scope."""
        for c in self.list_companies():
            if c.get("name", "").lower() == name.lower():
                log.info("Company '%s' already exists (id=%s)", name, c["id"])
                return c["id"]

        scope = [{"kind": "domain", "value": d} for d in domains]
        result = self.create_company(name, scope)
        company_id = result["id"]
        log.info("Created company '%s' (id=%s) with %d domain(s)", name, company_id, len(domains))
        return company_id

    # --- LLM Profiles ---

    def list_profiles(self) -> list[dict]:
        return self._api("GET", "/api/llm/profiles").get("profiles", [])

    # --- Settings ---

    def set_noise_profile(self, profile: str) -> dict:
        """Set global noise profile: off | quiet | balanced | aggressive."""
        return self._api("PUT", "/api/settings", json={"noise_profile": profile})

    def get_settings(self) -> dict:
        return self._api("GET", "/api/settings")

    # --- Tasks ---

    def create_task(
        self,
        description: str,
        goal: str,
        company_ids: list[int] | None = None,
        llm_profile_ids: list[int] | None = None,
        llm_rotate: bool | None = None,
        timeout_seconds: int = 0,
        name: str = "",
        category_id: int | None = None,
        seed_first_intent: bool = False,
        coverage_enabled: bool = True,
    ) -> dict:
        """Create a task via POST /api/tasks."""
        payload: dict = {
            "description": description,
            "goal": goal,
        }
        if name:
            payload["name"] = name
        if company_ids:
            payload["company_ids"] = company_ids
        if llm_profile_ids:
            payload["llm_profile_ids"] = llm_profile_ids
        if llm_rotate is not None:
            payload["llm_rotate"] = llm_rotate
        if timeout_seconds > 0:
            payload["timeout_seconds"] = timeout_seconds
        if category_id is not None:
            payload["category_id"] = category_id
        if seed_first_intent:
            payload["seed_first_intent"] = True
        if not coverage_enabled:
            payload["coverage_enabled"] = False

        return self._api("POST", "/api/tasks", json=payload)

    def add_task_scope(self, task_id: str, kind: str, value: str, reason: str = "orchestrator") -> dict:
        """Add a scope entry to a task.

        kind: root_domain | subdomain | cidr | ip | keyword
        ("domain" is also accepted and remapped to root_domain server-side.)
        """
        return self._api("POST", f"/api/tasks/{task_id}/scope", json={
            "kind": kind,
            "value": value,
            "source": "manual",
            "reason": reason,
        })

    def add_task_goal(self, task_id: str, text: str, vulnclass: str = "") -> dict:
        """Add an additional goal to an existing task."""
        body: dict = {"text": text}
        if vulnclass:
            body["vulnclass"] = vulnclass
        return self._api("POST", f"/api/tasks/{task_id}/goals", json=body)

    def pause_task(self, task_id: str) -> dict:
        # POST /api/tasks/{id}/pause — no body required.
        return self._api("POST", f"/api/tasks/{task_id}/pause")

    def resume_task(self, task_id: str) -> dict:
        # POST /api/tasks/{id}/resume — no body required.
        return self._api("POST", f"/api/tasks/{task_id}/resume")

    def list_tasks(self) -> list[dict]:
        return self._api("GET", "/api/tasks").get("tasks", [])

    def get_task(self, task_id: str) -> dict:
        return self._api("GET", f"/api/tasks/{task_id}")


# ---------------------------------------------------------------------------
# Task generation
# ---------------------------------------------------------------------------

TIER_CONFIG = {
    Tier.HIGH: {
        "noise_profile": "quiet",          # 2 req/s — slow and stealthy
        "group_size": 1,                    # 1 target per task (deep)
        "timeout_hours": 4,
        "goal_template": (
            "Perform a comprehensive penetration test of {url} ({host}). "
            "This target has the following characteristics: {characteristics}. "
            "Focus areas: authentication bypass, injection flaws (SQLi/XSS/SSRF/SSTI), "
            "access control weaknesses, sensitive data exposure, and business logic flaws. "
            "Enumerate all endpoints, fuzz parameters, test authentication mechanisms, "
            "and attempt privilege escalation where applicable. "
            "Report all confirmed vulnerabilities with proof-of-concept and severity rating."
        ),
        "description_template": "[T1] Deep pentest: {host}",
    },
    Tier.MEDIUM: {
        "noise_profile": "balanced",       # 5 req/s
        "group_size": 15,                   # ~15 targets per task
        "timeout_hours": 2,
        "goal_template": (
            "Perform a targeted security assessment of the following {count} web applications: "
            "{target_list}. "
            "These are medium-priority targets with known technology stacks. "
            "Focus on: common web vulnerabilities (OWASP Top 10), misconfigurations, "
            "default credentials, exposed admin interfaces, and known CVEs for detected technologies. "
            "Prioritize targets showing authentication pages or sensitive functionality."
        ),
        "description_template": "[T2] Targeted assessment: {hosts_summary}",
    },
    Tier.LOW: {
        "noise_profile": "aggressive",     # 20 req/s — fast sweep
        "group_size": 75,                   # ~75 targets per task
        "timeout_hours": 1,
        "goal_template": (
            "Perform a broad security sweep of the following {count} web properties: "
            "{target_list}. "
            "These are lower-priority targets (static pages, CDN-fronted, parked domains). "
            "Focus on: subdomain takeover indicators, exposed sensitive files "
            "(robots.txt, .git, .env, backup files), HTTP security header analysis, "
            "SSL/TLS misconfigurations, and any unexpected dynamic functionality. "
            "Flag anything that warrants deeper investigation in a follow-up task."
        ),
        "description_template": "[T3] Broad sweep: {hosts_summary}",
    },
}


def build_characteristics(t: Target) -> str:
    """Build a human-readable characteristics string for a single target."""
    parts = []
    if t.status_code:
        parts.append(f"HTTP {t.status_code}")
    if t.title:
        parts.append(f"title='{t.title[:80]}'")
    if t.tech:
        parts.append(f"tech=[{', '.join(t.tech[:5])}]")
    if t.nuclei_ids:
        parts.append(f"nuclei findings: {', '.join(t.nuclei_ids[:5])}")
    if t.tier_reasons:
        parts.append(f"signals: {', '.join(t.tier_reasons[:3])}")
    return "; ".join(parts) if parts else "no enrichment data"


def build_target_list(targets: list[Target]) -> str:
    """Build a compact target list string for grouped tasks."""
    lines = []
    for t in targets:
        info = t.url
        extras = []
        if t.title:
            extras.append(t.title[:40])
        if t.tech:
            extras.append(", ".join(t.tech[:3]))
        if extras:
            info += f" ({'; '.join(extras)})"
        lines.append(info)
    return "\n".join(lines)


def chunk(lst: list, size: int) -> list[list]:
    """Split a list into chunks of the given size."""
    return [lst[i:i + size] for i in range(0, len(lst), size)]


def generate_task_specs(
    grouped: dict[Tier, list[Target]],
    company_id: int,
    base_domains: list[str],
) -> list[dict]:
    """
    Generate ARTEX task creation specs from tiered targets.
    Returns a list of dicts ready to pass to ArtexClient.create_task().
    """
    specs = []
    task_num = 0

    for tier in Tier:
        targets = grouped[tier]
        if not targets:
            continue

        cfg = TIER_CONFIG[tier]
        group_size = cfg["group_size"]
        groups = chunk(targets, group_size)

        for group in groups:
            task_num += 1

            if tier == Tier.HIGH:
                # Individual task per target
                t = group[0]
                goal = cfg["goal_template"].format(
                    url=t.url,
                    host=t.host,
                    characteristics=build_characteristics(t),
                )
                desc = cfg["description_template"].format(host=t.host)
                hosts_in_group = [t.host]
            else:
                # Grouped task
                target_list = build_target_list(group)
                hosts_summary = ", ".join(t.host for t in group[:4])
                if len(group) > 4:
                    hosts_summary += f" +{len(group) - 4} more"

                goal = cfg["goal_template"].format(
                    count=len(group),
                    target_list=target_list,
                )
                desc = cfg["description_template"].format(hosts_summary=hosts_summary)
                hosts_in_group = [t.host for t in group]

            specs.append({
                "task_num": task_num,
                "tier": tier,
                "description": desc,
                "goal": goal,
                "company_id": company_id,
                "timeout_seconds": cfg["timeout_hours"] * 3600,
                "noise_profile": cfg["noise_profile"],
                "hosts": hosts_in_group,
                "target_count": len(group),
            })

    return specs


# ---------------------------------------------------------------------------
# Execution — create tasks in ARTEX
# ---------------------------------------------------------------------------

def execute_specs(
    client: ArtexClient,
    specs: list[dict],
    llm_profile_ids: list[int],
    llm_rotate: bool,
    dry_run: bool = False,
    stagger_seconds: int = 2,
    start_paused: bool = False,
) -> list[dict]:
    """
    Create ARTEX tasks from specs.

    If start_paused is True, tasks are created and immediately paused
    so you can review before letting them run.
    """
    created = []
    current_noise = None

    for i, spec in enumerate(specs):
        log.info(
            "[%d/%d] %s — %d target(s), tier %d, noise=%s",
            i + 1, len(specs),
            spec["description"],
            spec["target_count"],
            spec["tier"].value,
            spec["noise_profile"],
        )

        if dry_run:
            log.info("  [DRY RUN] would create task: %s", spec["description"])
            created.append({"spec": spec, "dry_run": True})
            continue

        # Switch noise profile if needed (global setting)
        if spec["noise_profile"] != current_noise:
            client.set_noise_profile(spec["noise_profile"])
            current_noise = spec["noise_profile"]
            log.info("  noise profile → %s", current_noise)

        # Create the task
        result = client.create_task(
            description=spec["description"],
            goal=spec["goal"],
            company_ids=[spec["company_id"]],
            llm_profile_ids=llm_profile_ids if llm_profile_ids else None,
            llm_rotate=llm_rotate if llm_rotate else None,
            timeout_seconds=spec["timeout_seconds"],
        )

        task_id = str(result.get("id", ""))
        log.info("  created task #%s", task_id)

        # Add scope entries for each host
        for host in spec["hosts"]:
            try:
                client.add_task_scope(task_id, "domain", host, reason="orchestrator-tier-assignment")
            except Exception as e:
                log.warning("  failed to add scope %s to task #%s: %s", host, task_id, e)

        # Optionally pause immediately after creation
        if start_paused:
            try:
                client.pause_task(task_id)
                log.info("  paused task #%s (review before resuming)", task_id)
            except Exception as e:
                log.warning("  failed to pause task #%s: %s", task_id, e)

        created.append({"spec": spec, "task_id": task_id, "result": result})

        # Stagger to avoid overwhelming ARTEX
        if i < len(specs) - 1:
            time.sleep(stagger_seconds)

    return created


# ---------------------------------------------------------------------------
# Reporting
# ---------------------------------------------------------------------------

def print_summary(specs: list[dict], created: list[dict]) -> None:
    """Print a table summarizing what was created."""
    tier_counts = {Tier.HIGH: 0, Tier.MEDIUM: 0, Tier.LOW: 0}
    tier_targets = {Tier.HIGH: 0, Tier.MEDIUM: 0, Tier.LOW: 0}

    for spec in specs:
        tier_counts[spec["tier"]] += 1
        tier_targets[spec["tier"]] += spec["target_count"]

    print("\n" + "=" * 70)
    print("ARTEX ORCHESTRATOR — EXECUTION SUMMARY")
    print("=" * 70)
    print(f"{'Tier':<8} {'Tasks':<8} {'Targets':<10} {'Noise':<12} {'Timeout':<10}")
    print("-" * 70)
    for tier in Tier:
        cfg = TIER_CONFIG[tier]
        print(
            f"  {tier.value:<6} {tier_counts[tier]:<8} {tier_targets[tier]:<10} "
            f"{cfg['noise_profile']:<12} {cfg['timeout_hours']}h"
        )
    total_tasks = sum(tier_counts.values())
    total_targets = sum(tier_targets.values())
    print("-" * 70)
    print(f"  Total  {total_tasks:<8} {total_targets:<10}")
    print("=" * 70)

    if created:
        print("\nCreated tasks:")
        for c in created:
            tid = c.get("task_id", "DRY-RUN")
            desc = c["spec"]["description"]
            print(f"  #{tid}: {desc}")
    print()


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

def main():
    parser = argparse.ArgumentParser(
        description="ARTEX Orchestrator — triage subdomains and create pentest tasks",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  # Dry run — domains auto-detected from httpx
  python3 artex_orchestrator.py \\
      --artex-url http://localhost:1337 \\
      --httpx-file alive.jsonl \\
      --nuclei-file nuclei_findings.txt \\
      --company "Target Corp" \\
      --dry-run

  # Dry run — explicit domain override
  python3 artex_orchestrator.py \\
      --artex-url http://localhost:1337 \\
      --httpx-file alive.jsonl \\
      --nuclei-file nuclei_findings.txt \\
      --company "Target Corp" \\
      --domains testxyz.com rootxyz.com mooxyz.com \\
      --dry-run

  # Create tasks, start paused for review
  python3 artex_orchestrator.py \\
      --artex-url http://localhost:1337 \\
      --password 'your-artex-password' \\
      --httpx-file alive.jsonl \\
      --nuclei-file nuclei_findings.txt \\
      --company "Target Corp" \\
      --start-paused

  # Full auto — create and let them run
  python3 artex_orchestrator.py \\
      --artex-url http://localhost:1337 \\
      --password 'your-artex-password' \\
      --httpx-file alive.jsonl \\
      --nuclei-file nuclei_findings.txt \\
      --company "Target Corp" \\
      --llm-profile-ids 1 2 \\
      --llm-rotate
        """,
    )

    # Required
    parser.add_argument("--artex-url", required=True, help="ARTEX base URL (e.g. http://localhost:1337)")
    parser.add_argument("--httpx-file", required=True, type=Path, help="Path to httpx JSONL output")
    parser.add_argument("--company", required=True, help="Company name in ARTEX")
    parser.add_argument("--domains", nargs="+", default=None,
                        help="Root domain(s) — auto-detected from httpx if omitted "
                             "(e.g. target.com rootxyz.com mooxyz.com)")

    # Optional
    parser.add_argument("--nuclei-file", type=Path, help="Path to nuclei findings output")
    parser.add_argument("--password", default="", help="ARTEX password (or set ARTEX_PASSWORD env var)")
    parser.add_argument("--llm-profile-ids", nargs="+", type=int, default=[], help="LLM profile IDs for tasks")
    parser.add_argument("--llm-rotate", action="store_true", help="Rotate across LLM profiles per intent")
    parser.add_argument("--dry-run", action="store_true", help="Show plan without creating tasks")
    parser.add_argument("--start-paused", action="store_true", help="Create tasks in paused state for review")
    parser.add_argument("--stagger", type=int, default=2, help="Seconds between task creation (default: 2)")
    parser.add_argument(
        "--tier1-group", type=int, default=1,
        help="Override Tier 1 group size (default: 1 = individual tasks)"
    )
    parser.add_argument(
        "--tier2-group", type=int, default=15,
        help="Override Tier 2 group size (default: 15)"
    )
    parser.add_argument(
        "--tier3-group", type=int, default=75,
        help="Override Tier 3 group size (default: 75)"
    )

    args = parser.parse_args()

    # Apply group size overrides
    TIER_CONFIG[Tier.HIGH]["group_size"] = args.tier1_group
    TIER_CONFIG[Tier.MEDIUM]["group_size"] = args.tier2_group
    TIER_CONFIG[Tier.LOW]["group_size"] = args.tier3_group

    # --- Parse inputs ---
    if not args.httpx_file.exists():
        log.error("httpx file not found: %s", args.httpx_file)
        sys.exit(1)

    targets = parse_httpx(args.httpx_file)
    if not targets:
        log.error("No targets parsed from httpx output")
        sys.exit(1)

    # Derive root domains from httpx hosts if not explicitly provided
    if args.domains:
        domains = args.domains
        log.info("Using %d explicit domain(s): %s", len(domains), ", ".join(domains))
    else:
        domains = extract_root_domains(targets)
        log.info("Auto-detected %d root domain(s) from httpx: %s", len(domains), ", ".join(domains))
    if not domains:
        log.error("No root domains found — provide --domains or check httpx input")
        sys.exit(1)

    if args.nuclei_file and args.nuclei_file.exists():
        parse_nuclei(args.nuclei_file, targets)
    elif args.nuclei_file:
        log.warning("nuclei file not found: %s — continuing without nuclei enrichment", args.nuclei_file)

    # --- Tier ---
    grouped = apply_tiering(targets)

    # --- ARTEX API ---
    import os
    password = args.password or os.environ.get("ARTEX_PASSWORD", "")

    if not args.dry_run and not password:
        log.error("ARTEX password required (--password or ARTEX_PASSWORD env var)")
        sys.exit(1)

    client = ArtexClient(args.artex_url, password)

    if not args.dry_run:
        client.login()

    # Ensure company exists
    company_id = 0
    if not args.dry_run:
        company_id = client.get_or_create_company(args.company, domains)
    else:
        company_id = -1  # placeholder for dry run

    # --- Generate task specs ---
    specs = generate_task_specs(grouped, company_id, domains)

    if not specs:
        log.warning("No task specs generated — all targets filtered out?")
        sys.exit(0)

    # --- Show plan ---
    print_summary(specs, [])

    if args.dry_run:
        log.info("Dry run complete. %d tasks would be created.", len(specs))
        # Dump specs to JSON for inspection
        out_path = Path("artex_plan.json")
        with open(out_path, "w") as f:
            json.dump(
                [
                    {
                        "task_num": s["task_num"],
                        "tier": s["tier"].value,
                        "description": s["description"],
                        "goal": s["goal"][:200] + "..." if len(s["goal"]) > 200 else s["goal"],
                        "noise_profile": s["noise_profile"],
                        "target_count": s["target_count"],
                        "hosts": s["hosts"][:5],
                    }
                    for s in specs
                ],
                f,
                indent=2,
            )
        log.info("Plan written to %s", out_path)
        return

    # --- Execute ---
    created = execute_specs(
        client=client,
        specs=specs,
        llm_profile_ids=args.llm_profile_ids,
        llm_rotate=args.llm_rotate,
        stagger_seconds=args.stagger,
        start_paused=args.start_paused,
    )

    print_summary(specs, created)
    log.info("Done. %d tasks created in ARTEX.", len(created))


if __name__ == "__main__":
    main()
