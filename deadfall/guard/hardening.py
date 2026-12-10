"""Process, subprocess-environment, redirect-credential, and symlink hardening (PARITY-042)."""

from __future__ import annotations

import os
import posixpath
import re
import sys
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

# Environment variables stripped from worker subprocesses so control-plane secrets cannot leak.
_SENSITIVE_ENV_EXACT = frozenset(
    {
        "DATABASE_URL",
        "DEADFALL_DSN",
        "DEADFALL_JWT_KEY_DIR",
        "DEADFALL_ARCHIVE_ENC_KEY",
        "DEADFALL_ARCHIVE_S3_SECRET_KEY",
        "DEADFALL_ARCHIVE_S3_ACCESS_KEY",
        "PGPASSWORD",
        "PYTHONSTARTUP",
        "PYTHONPATH",
        "LD_PRELOAD",
        "DYLD_INSERT_LIBRARIES",
    }
)

_SENSITIVE_ENV_PATTERNS = (
    re.compile(r"(?:^|_)(?:API_KEY|SECRET|SECRET_KEY|ACCESS_KEY|PASSWORD|PASSWD|PRIVATE_KEY|JWT|BEARER)(?:$|_)", re.I),
    re.compile(r"^(?:OPENAI|ANTHROPIC|AWS|GEMINI|GOOGLE|GITHUB|SLACK|TELEGRAM|BRAVE|TAVILY|KEENABLE)_", re.I),
    re.compile(r"^POSTGRES_", re.I),
)

_SAFE_PASSTHROUGH_ENV = frozenset(
    {
        "PATH",
        "HOME",
        "USER",
        "LOGNAME",
        "SHELL",
        "LANG",
        "LC_ALL",
        "LC_CTYPE",
        "TERM",
        "TMPDIR",
        "TEMP",
        "TMP",
        "TZ",
        "HTTP_PROXY",
        "HTTPS_PROXY",
        "ALL_PROXY",
        "NO_PROXY",
        "http_proxy",
        "https_proxy",
        "all_proxy",
        "no_proxy",
        "SSL_CERT_FILE",
        "REQUESTS_CA_BUNDLE",
        "CURL_CA_BUNDLE",
        "NODE_EXTRA_CA_CERTS",
        "DEADFALL_WORDLISTS_DIR",
    }
)


def is_sensitive_env_key(key: str) -> bool:
    if key in _SAFE_PASSTHROUGH_ENV:
        return False
    if key in _SENSITIVE_ENV_EXACT:
        return True
    return any(p.search(key) for p in _SENSITIVE_ENV_PATTERNS)


def sealed_subprocess_env(
    base_env: dict[str, str] | None = None,
    *,
    extra: dict[str, str] | None = None,
    allow_keys: set[str] | frozenset[str] | None = None,
) -> dict[str, str]:
    """Return a sealed copy of the environment stripping control-plane secrets & import hijack vars."""
    source = os.environ if base_env is None else base_env
    allowed = allow_keys or frozenset()
    out: dict[str, str] = {}
    for k, v in source.items():
        if k in allowed or not is_sensitive_env_key(k):
            out[k] = v
    if extra:
        out.update(extra)
    return out


def apply_child_hardening() -> None:
    """Child preexec_fn: set PR_SET_NO_NEW_PRIVS on Linux so workers cannot escalate privileges."""
    if not sys.platform.startswith("linux"):
        return
    try:
        import ctypes

        libc = ctypes.CDLL(None, use_errno=True)
        # PR_SET_NO_NEW_PRIVS = 38
        libc.prctl(38, 1, 0, 0, 0)
    except Exception:
        pass


def harden_python_argv(argv: list[str]) -> list[str]:
    """Inject Python -P (safe path) to prevent workspace import shadowing when launching Python."""
    if not argv:
        return argv
    exe = posixpath.basename(argv[0]).lower()
    if re.fullmatch(r"python(\d+(\.\d+)*)?", exe):
        if "-P" not in argv[1:4] and "-I" not in argv[1:4]:
            return [argv[0], "-P", *argv[1:]]
    return list(argv)


def safe_resolve_within(root: str | Path, relative: str | Path, *, allow_root: bool = True) -> Path:
    """Resolve `relative` inside `root`, rejecting traversal and any symlink escaping `root`."""
    root_path = Path(root).resolve()
    rel_str = str(relative or "")
    if "\x00" in rel_str or Path(rel_str).is_absolute():
        raise ValueError("invalid path")

    rel_parts = [part for part in Path(rel_str).parts if part not in ("", ".")]
    cur = root_path
    for part in rel_parts:
        if part == "..":
            raise ValueError("path escapes root")
        cur = cur / part
        if cur.is_symlink():
            target = cur.resolve()
            if root_path not in target.parents and target != root_path:
                raise ValueError("symlink escapes root")
    resolved = cur.resolve()
    if root_path not in resolved.parents and resolved != root_path:
        raise ValueError("path escapes root")
    if resolved == root_path and not allow_root:
        raise ValueError("operation on root directory is not permitted")
    return resolved


_PIPE_DENY_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"\b(?:curl|wget)\b[^\n|]*\|\s*(?:env\s+)?(?:sh|bash|zsh|dash|ksh|python\d*|perl|ruby)\b", re.I),
     "piping remote download directly into a shell/interpreter is denied"),
    (re.compile(r"\bbase64\b[^\n|]*(?:-d|--decode)[^\n|]*\|\s*(?:sh|bash|zsh|dash)\b", re.I),
     "piping base64-decoded payload directly into a shell is denied"),
    (re.compile(r"/dev/(?:tcp|udp)/", re.I),
     "bash /dev/tcp or /dev/udp socket redirection is denied"),
)


def check_shell_pipe_denylist(command: str) -> str | None:
    """Return a denial reason if `command` matches a dangerous shell-pipe pattern, else None."""
    text = str(command or "")
    for pat, reason in _PIPE_DENY_PATTERNS:
        if pat.search(text):
            return reason
    return None


def origin_of(url: str) -> tuple[str, str, int]:
    """Return canonical (scheme, hostname, port) origin tuple for credential pinning."""
    parsed = urlsplit(str(url or ""))
    scheme = parsed.scheme.lower()
    host = (parsed.hostname or "").lower()
    port = parsed.port or (443 if scheme == "https" else 80 if scheme == "http" else 0)
    return scheme, host, port


def strip_auth_on_cross_origin_redirect(initial_origin: tuple[str, str, int], request: Any) -> None:
    """Strip LLM API credentials if an HTTP redirect crosses origins."""
    target_origin = origin_of(str(getattr(request, "url", "")))
    if target_origin != initial_origin:
        headers = getattr(request, "headers", None)
        if headers is not None:
            for hdr in ("authorization", "x-api-key", "api-key", "x-goog-api-key"):
                headers.pop(hdr, None)
