#!/usr/bin/env python3
"""Seed the bundled offensive scanners as DEADFALL custom command-tools.

The tools image (Dockerfile.tools / install-tools.sh) ships scanner binaries,
and the agent can already run them through the generic `bash` tool. Registering
each scanner as its own `kind=command` custom tool gives two things bash cannot:

  1. Per-tool telemetry. Every call records a tool_usage row keyed by the tool
     name, so GET /api/tools reports a `calls` count per scanner and the web UI
     breaks them out (bash runs all collapse into one "bash" bucket).
  2. A named, schema'd entry point the planner/worker can call directly.

Idempotent and API-driven: POST each tool, and PUT to update if it already
exists. Safe to re-run.

Command templates reference only REQUIRED params, because the renderer
substitutes each {param} as a single shell-quoted token and leaves an absent
param as a literal `{name}`. Optional flags are baked into the template.

Usage:
    scripts/seed_offensive_tools.py <base_url> <token_file>
e.g. scripts/seed_offensive_tools.py http://127.0.0.1:9999 /path/to/token
"""
import json
import sys
import urllib.request
import urllib.error

BASE = sys.argv[1].rstrip("/")
TOKEN = open(sys.argv[2]).read().strip()

AGENTS = ["planner", "worker"]


def _str(desc, required=True):
    return {"type": "string", "description": desc}


def tool(key, description, command, params, *, timeout_ms=120000, required=None):
    """params: {name: description}. All listed params are required (see module docstring)."""
    props = {name: _str(d) for name, d in params.items()}
    schema = {"type": "object", "properties": props, "required": list(props)}
    if required is not None:
        schema["required"] = required
    return {
        "key": key,
        "description": description,
        "kind": "command",
        "enabled": True,
        "agents": AGENTS,
        "schema": schema,
        "exec": {"command": command, "timeout_ms": timeout_ms},
    }


# key, human description, command template, {param: desc}
TOOLS = [
    tool("nuclei", "Nuclei template-based vulnerability scanner against a single URL.",
         "nuclei -u {url} -silent -jsonl -duc -ni", {"url": "Target URL, e.g. https://host/"},
         timeout_ms=300000),
    tool("httpx", "Probe a URL with httpx: status, title, tech detection (JSON).",
         "printf '%s' {url} | httpx -silent -json -title -status-code -tech-detect -follow-redirects",
         {"url": "Target URL or host"}),
    tool("subfinder", "Passive subdomain enumeration for a domain.",
         "subfinder -d {domain} -silent", {"domain": "Root domain, e.g. example.com"}),
    tool("naabu", "TCP connect port scan of a host (no raw sockets needed).",
         "naabu -host {host} -silent -s c", {"host": "Target host or IP"}, timeout_ms=300000),
    tool("dnsx", "Resolve a host: A/AAAA/CNAME records with responses.",
         "printf '%s' {host} | dnsx -silent -a -aaaa -cname -resp", {"host": "Hostname to resolve"}),
    tool("tlsx", "TLS grab for a host:port — subject, SAN, issuer (JSON).",
         "printf '%s' {host} | tlsx -silent -json -so -cn -san", {"host": "host or host:port"}),
    tool("asnmap", "Map a domain to its ASN / netblocks.",
         "asnmap -d {domain} -silent", {"domain": "Root domain"}),
    tool("katana", "Crawl a URL (depth 2, JS parsing) and list discovered endpoints.",
         "katana -u {url} -silent -jc -d 2", {"url": "Seed URL"}, timeout_ms=300000),
    tool("alterx", "Generate subdomain permutations for a domain.",
         "printf '%s' {domain} | alterx -silent", {"domain": "Root domain"}),
    tool("interactsh_client", "Register an interactsh OOB client and listen ~15s for interactions.",
         "timeout 15 interactsh-client -json -v || true", {}, timeout_ms=20000),
    tool("ffuf", "Content discovery: fuzz a URL (put FUZZ where the path varies) "
                 "against the OneListForAll micro wordlist (~38k); filters common "
                 "hit codes. For deeper fuzzing use bash with "
                 "/usr/share/wordlists/onelistforallshort.txt.",
         "ffuf -u {url} -w /usr/share/wordlists/onelistforallmicro.txt -t 100 -ac -mc 200,204,301,302,307,401,403 -s",
         {"url": "URL with the FUZZ keyword, e.g. https://host/FUZZ"},
         timeout_ms=300000),
    tool("kr", "Kiterunner: scan a URL for API routes.",
         "kr scan {url} -x 10 -j 50", {"url": "Target URL"}, timeout_ms=300000),
    tool("ast_grep", "Structural code search (ast-grep) for a pattern under a path.",
         "ast-grep run -p {pattern} {path}",
         {"pattern": "ast-grep pattern", "path": "Directory or file to search"}),
    tool("sqlmap", "Automated SQL injection test of a URL (non-interactive, level/risk 1).",
         "sqlmap -u {url} --batch --level=1 --risk=1 --crawl=0 --flush-session",
         {"url": "Target URL (include a parameter to test)"}, timeout_ms=300000),
    tool("exiftool", "Read embedded metadata from a file.",
         "exiftool {file}", {"file": "Path to a file in the container"}),
    tool("masscan", "Fast raw-socket port scan (ports 1-1000). Needs CAP_NET_RAW, "
                    "granted by docker-compose.tools.yml.",
         "masscan {host} -p1-1000 --rate 1000", {"host": "Target host or IP"}, timeout_ms=300000),
    tool("wafw00f", "Fingerprint the WAF protecting a URL.",
         "wafw00f {url}", {"url": "Target URL"}),
    # bbot: two separate tools enforcing the skill's mode separation.
    # Never mix passive and active modules in one run (see skills/bbot-recon/SKILL.md).
    tool("bbot_passive",
         "bbot passive recon (Mode P): subdomain enum via third-party sources only — "
         "target is never contacted. Modules: crt, crt_db, certspotter, dnsdumpster, "
         "hackertarget, anubisdb, rapiddns, subdomaincenter, urlscan, wayback, asn, shodan_idb. "
         "Output written to /app/data/bbot/<scan_name>/; ingest with ingest_bbot afterwards. "
         "Use for programs banning scanners or when active scanning is not permitted.",
         "bbot -s {domain} "
         "-m crt,crt_db,certspotter,dnsdumpster,hackertarget,anubisdb,rapiddns,subdomaincenter,urlscan,wayback,asn,shodan_idb "
         "-om json,txt -o /app/data/bbot -n {scan_name} -y --no-deps 2>&1",
         {"domain": "Root domain to enumerate, e.g. example.com",
          "scan_name": "Short label for this scan, e.g. passive-subdoms"},
         timeout_ms=1800000),
    tool("bbot_active",
         "bbot active-safe recon (Mode A): adds DNS resolution, subdomain-takeover checks "
         "(baddns), TLS certs, robots/securitytxt, oauth, graphql introspection, badsecrets, "
         "and the http spider on top of passive modules. Only use when the program explicitly "
         "allows active scanning. Never mix with passive-only runs.",
         "bbot -t {domain} "
         "-m dnsresolve,dnscommonsrv,baddns,baddns_direct,sslcert,robots,securitytxt,"
         "oauth,graphql_introspection,fingerprintx,badsecrets,retirejs "
         "-om json,txt -o /app/data/bbot -n {scan_name} -y --no-deps 2>&1",
         {"domain": "In-scope domain or host to scan, e.g. example.com",
          "scan_name": "Short label for this scan, e.g. active-safe"},
         timeout_ms=1800000),
]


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
    except Exception as e:  # noqa: BLE001
        return 0, str(e)


def main():
    created, updated, failed = 0, 0, 0
    for t in TOOLS:
        status, resp = call("POST", "/api/tools/custom", t)
        if status in (200, 201):
            created += 1
            print(f"  created {t['key']}")
        elif status == 409:
            # already exists -> update the mutable fields
            edit = {k: t[k] for k in ("description", "schema", "agents", "enabled", "kind", "exec")}
            st2, _ = call("PUT", f"/api/tools/custom/{t['key']}", edit)
            if st2 == 200:
                updated += 1
                print(f"  updated {t['key']}")
            else:
                failed += 1
                print(f"  FAILED update {t['key']}: HTTP {st2}")
        else:
            failed += 1
            print(f"  FAILED create {t['key']}: HTTP {status} {str(resp)[:160]}")
    print(f"done: {created} created, {updated} updated, {failed} failed, of {len(TOOLS)} tools")
    sys.exit(1 if failed else 0)


if __name__ == "__main__":
    main()
