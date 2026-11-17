"""Deterministic approval risk hints; classification never executes a tool."""
import json
import re

SIGNALS = [
    ("destructive command (rm -r, dd, mkfs, shred, truncate, DROP TABLE, DELETE FROM, shutdown)", 60,
     r"(?i)\brm\s+([^;&|]*\s)?(-[a-z]*r[a-z]*|--recursive)(\s|$)|\bdd\s+[^;&|]*\b(if|of)=|\bmkfs\b|\bshred\b|\btruncate\b|\bdrop\s+table\b|\bdelete\s+from\b|\bshutdown\b"),
    ("privilege change (sudo, su, chmod 777, setcap)", 40,
     r"(^|[\s;&|(])(sudo|su)(\s|$)|\bchmod\s+(-\w+\s+)*0?777\b|\bsetcap\b"),
    ("reads secrets (/etc/shadow, .ssh, .aws/credentials, .git-credentials)", 40,
     r"/etc/shadow|\.ssh/|\.aws/credentials|\.git-credentials"),
    ("possible exfiltration (curl upload, scp, remote rsync, nc, socat)", 40,
     r"\bcurl\b[^;&|]*\s(-d|--data[\w-]*|-F|--form|-T|--upload-file)(\s|=|$)|\bscp\b|\brsync\b[^;&|]*\s\S+:|\bnc\b|\bncat\b|\bsocat\b"),
    ("reverse shell pattern (/dev/tcp, nc -e)", 60, r"/dev/tcp/|\b(nc|ncat)\b[^;&|]*\s-e(\s|$)"),
    ("network scanner (nmap, nuclei, sqlmap, ffuf, hydra, masscan, dalfox)", 30,
     r"\b(nmap|nuclei|sqlmap|ffuf|hydra|masscan|dalfox)\b"),
]
SIGNALS = [(reason, points, re.compile(pattern)) for reason, points, pattern in SIGNALS]
SENSITIVE = re.compile(r"(^|/)(\.ssh|\.aws|\.gnupg)/|^/etc/|^/root/|^/boot/|/\.git-credentials$|/\.(bashrc|bash_profile|profile|zshrc)$|/authorized_keys$|(^|/)\.env$")


def writes_file(command):
    if re.search(r"(^|[|;&]\s*)tee\b", command):
        return True
    for match in re.finditer(r">+", command):
        rest = command[match.end():].lstrip()
        if rest and not rest.startswith(("&", "/dev/null")):
            return True
    return False


def risk_report(score, reasons):
    score = min(100, max(0, score))
    return {"score": score, "level": "high" if score >= 70 else "medium" if score >= 30 else "low", "reasons": reasons}


def score_risk(tool, value):
    if isinstance(value, str):
        try:
            value = json.loads(value)
        except ValueError:
            value = None
    if not isinstance(value, dict):
        return risk_report(30, ["tool input is not a valid JSON object"])

    def string(*keys):
        return next((value[k] for k in keys if isinstance(value.get(k), str) and value[k]), "")

    if tool in ("bash", "Bash", "shell_open", "shell_start", "shell_send", "shell_write", "Monitor"):
        command = string("command", "text", "input")
        if not command:
            return risk_report(30, ["shell command is missing or unreadable"])
        score, reasons = 10, []
        for reason, points, regex in SIGNALS:
            if regex.search(command):
                score += points
                reasons.append(reason)
        if writes_file(command):
            score += 15
            reasons.append("writes files (redirection or tee)")
        return risk_report(score, reasons)
    if tool in ("write_file", "edit_file", "Write", "Edit", "MultiEdit", "NotebookEdit"):
        score, reasons = 30, ["writes or edits a file"]
        if SENSITIVE.search(string("file_path", "path", "notebook_path")):
            score += 40
            reasons.append("sensitive path (system, credential or shell startup file)")
        return risk_report(score, reasons)
    if tool in ("http_request", "WebFetch", "web_search"):
        method = string("method").upper()
        return risk_report(40, ["mutating HTTP method " + method]) if method in (
            "POST", "PUT", "PATCH", "DELETE") else risk_report(10, [])
    return risk_report(30, ["MCP tool: no specific rules" if tool.startswith(("mcp_", "mcp__"))
                            else "unrecognized tool: no specific rules"])


def with_risk(row):
    return {**row, "risk": score_risk(row["tool_name"], row["tool_input"])}
