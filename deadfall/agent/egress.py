"""Execution egress shared by built-in, custom, and interactive tools."""

from pathlib import Path
import ssl
from urllib.parse import urlsplit, urlunsplit
import base64

from deadfall.db.settings import get_setting

_recording_proxy = ""
_ca_cert = ""
PACE_USER = "deadfall-pace"
DEFAULT_TARGET_USER_AGENT = (
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 11_1) "
    "AppleWebKit/537.36 (KHTML, like Gecko) Chrome/87.0.4280.88 Safari/537.36"
)


async def target_user_agent(task_id=None) -> str:
    """Resolve effective target User-Agent: per-task scanner UA > env > default browser UA."""
    import os

    if task_id is not None:
        try:
            from deadfall.db.connection import pool

            task_ua = await pool().fetchval("SELECT scanner_user_agent FROM tasks WHERE id=$1", int(task_id))
            if isinstance(task_ua, str) and task_ua.strip():
                return task_ua.strip()
        except Exception:
            pass
    for env_key in ("DEADFALL_TARGET_USER_AGENT", "ARTEX_TARGET_USER_AGENT"):
        val = (os.environ.get(env_key) or "").strip()
        if val:
            return val
    return DEFAULT_TARGET_USER_AGENT


def mark_proxy(proxy):
    parsed = urlsplit(proxy)
    if parsed.hostname and parsed.username is None:
        return urlunsplit(parsed._replace(netloc=f"{PACE_USER}:{PACE_USER}@" + parsed.netloc))
    return proxy


def is_pace_marker(value):
    try:
        scheme, encoded = (value or "").strip().split(None, 1)
        return scheme.lower() == "basic" and base64.b64decode(encoded, validate=True).decode().split(":")[0] in (PACE_USER, "artex-pace")
    except (ValueError, UnicodeError):
        return False


def configure(recording_proxy: str = "", ca_cert: str = "") -> None:
    global _recording_proxy, _ca_cert
    _recording_proxy = recording_proxy
    _ca_cert = ca_cert


async def execution_proxy(task_id=None, work_dir=None) -> str:
    try:
        capture = await get_setting("traffic_capture", True)
        upstream = await get_setting("global_proxy", "")
    except RuntimeError:  # Standalone tools can run without an application DB.
        capture, upstream = False, ""
    proxy = _recording_proxy if capture and _recording_proxy else upstream
    return (proxy if "://" in proxy else "http://" + proxy) if proxy else ""


async def bash_proxy_env(task_id=None, work_dir=None) -> dict[str, str]:
    proxy = await execution_proxy(task_id, work_dir)
    if not proxy:
        return {}
    captured = _uses_recording(proxy) and _ca_cert and Path(_ca_cert).is_file()
    selected = mark_proxy(proxy) if captured else proxy
    result = {name: selected for name in ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY",
                                      "http_proxy", "https_proxy", "all_proxy")}
    result["NODE_USE_ENV_PROXY"] = "1"
    if captured:
        result.update({name: _ca_cert for name in (
            "SSL_CERT_FILE", "CURL_CA_BUNDLE", "REQUESTS_CA_BUNDLE", "GIT_SSL_CAINFO", "NODE_EXTRA_CA_CERTS",
        )})
    return result


def _uses_recording(proxy):
    address = _recording_proxy
    if address and "://" not in address:
        address = "http://" + address
    return bool(address and address == proxy)


async def execution_headers(task_id=None, work_dir=None, *, proxy=None) -> dict[str, str]:
    if task_id is None:
        return {}
    selected = await execution_proxy(task_id, work_dir) if proxy is None else proxy
    return {"X-Deadfall-Task": str(task_id)} if _uses_recording(selected) else {}


async def execution_ssl_context(task_id=None, work_dir=None, *, proxy=None) -> ssl.SSLContext:
    selected = await execution_proxy(task_id, work_dir) if proxy is None else proxy
    context = ssl.create_default_context()
    if _uses_recording(selected) and _ca_cert and Path(_ca_cert).is_file():
        context.load_verify_locations(_ca_cert)
    return context
