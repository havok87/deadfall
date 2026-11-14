#!/usr/bin/env python3
"""Apply the recommended agent configuration to a running DEADFALL instance.

Applies orchestration discipline and offensive tools while preserving skill
visibility and the installation's staged skill-policy rollout.

Idempotent and API-driven, so it is safe to re-run. Intended as the post-deploy
step for the tools image (see docker-compose.tools.yml).

Usage:
    scripts/apply_recommended_config.py <base_url> <token_file>
e.g. scripts/apply_recommended_config.py http://127.0.0.1:9997 /path/to/token
"""
import json
import sys
import urllib.request
import urllib.error

BASE = sys.argv[1].rstrip("/")
TOKEN = open(sys.argv[2]).read().strip()

PROMPT_AGENTS = ("planner", "worker")

IMPROVED_GOAL = (
    "Authorized security assessment of TARGET (replace TARGET with the in-scope URL). "
    "Work in this order and stay disciplined: 1. Brief recon (~15 min max): map endpoints and "
    "parameters. Do not loop on recon. 2. For each vuln class (SQLi, reflected/stored/DOM XSS, SSRF, "
    "path traversal, auth/access-control, injection), pick the single most promising injection point "
    "and confirm it with a concrete request/response proof. 3. The MOMENT a vulnerability is confirmed, "
    "immediately call report_finding with the exact request, the observed evidence, and a severity -- "
    "before probing anything else. 4. Never re-run an exploration line that produced no new facts; mark "
    "it exhausted and move to a different class or endpoint. 5. Depth over breadth: a few well-proven, "
    "recorded findings beat broad unrecorded scanning. Record every confirmed finding with evidence."
)

PLANNER_ADD = (
    "\n\n### ORCHESTRATION RULES — FOLLOW STRICTLY\n"
    "1. NEVER re-dispatch an intent/line whose previous run recorded ZERO new facts. Mark it exhausted and switch "
    "to a different vuln class or endpoint. Re-dispatching the same line is a failure.\n"
    "2. Dispatch at most 2 intents per round, and only after the previous round's workers persisted results. Do "
    "not fan out broadly.\n"
    "3. Your ONLY success metric is confirmed findings RECORDED via report_finding. Number of intents, recon "
    "volume, and breadth are NOT success. Converge aggressively toward recording.\n"
    "4. If a worker returns evidence of a vulnerability, ensure it is recorded before dispatching anything new.\n"
    "5. A large tool/skill set is available — do NOT try to use all of it. Choose the few that directly advance a "
    "confirmed-vuln hypothesis."
)
WORKER_ADD = (
    "\n\n### RECORDING RULES — FOLLOW STRICTLY\n"
    "1. The INSTANT a request/response proves a vulnerability, call report_finding immediately (exact request, "
    "evidence, severity) BEFORE any further probing, pivoting, or tool use. A proven-but-unrecorded vuln is a failure.\n"
    "2. Spend only a few steps per intent. If you cannot confirm quickly, record what you found as a fact and stop; "
    "do not loop.\n"
    "3. Many tools are available; use only the one or two that directly test your current hypothesis. No broad "
    "scanning for its own sake.\n"
    "4. Prefer one proven, recorded finding over extensive unrecorded scanning."
)
ADDENDA = {"planner": PLANNER_ADD, "worker": WORKER_ADD}
TEMPLATE_NKEY = "recommended-skills-v1"


def call(method, path, body=None):
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(
        BASE + path, data=data, method=method,
        headers={"Authorization": "Bearer " + TOKEN, "Content-Type": "application/json"},
    )
    try:
        with urllib.request.urlopen(req, timeout=60) as r:
            raw = r.read().decode()
            return r.status, (json.loads(raw) if raw.strip() else {})
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode()


def main():
    # 1. Tools ON: enable every custom (non-system) tool.
    _, tools = call("GET", "/api/tools")
    custom = [t for t in tools.get("tools", []) if not t.get("system")]
    for t in custom:
        call("PUT", f"/api/tools/custom/{t['key']}", {"enabled": True})
    print(f"tools: enabled {len(custom)} custom tools")

    # 2. The runtime migration installs skill contracts and defaults to Observe.
    # Preserve operator visibility, including deliberately restricted allowlists.
    print("skills: existing visibility and rollout mode preserved")

    # 3. Append discipline without erasing operator instructions or skill contracts.
    for agent in PROMPT_AGENTS:
        status, current = call("GET", f"/api/agents/{agent}")
        if status != 200 or not isinstance(current, dict):
            raise RuntimeError(f"Cannot read active prompt for {agent}: HTTP {status}")
        base = current["prompt"]
        if ADDENDA[agent].strip() not in base:
            call("PUT", f"/api/agents/{agent}/prompt",
                 {"template": base + ADDENDA[agent], "note": "recommended orchestration with skill prerequisites"})
    print(f"prompts: orchestration steering applied to {', '.join(PROMPT_AGENTS)}")

    # 4. Improved-goal template (skip if it already exists).
    _, existing = call("GET", "/api/task-templates")
    names = {t.get("nkey") for t in existing.get("templates", [])}
    if TEMPLATE_NKEY in names:
        print("template: 'Recommended (skills)' already present, skipped")
    else:
        st, _ = call("POST", "/api/task-templates", {
            "name": "Recommended (skills)", "nkey": TEMPLATE_NKEY,
            "description": "Focused goal, orchestration discipline, and per-intent skill prerequisites.",
            "goal": IMPROVED_GOAL, "intercept_rules": [],
        })
        print(f"template: created 'Recommended (skills)' (http {st})")

    print("done — recommended configuration applied; use each task's Skills tab for staged enforcement")


if __name__ == "__main__":
    main()
