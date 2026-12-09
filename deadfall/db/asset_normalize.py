"""Canonical keys shared by registration, matching and restore."""

import ipaddress
from urllib.parse import urlsplit, urlunsplit
import idna
from publicsuffix2 import get_sld, get_tld


def domain(value):
    v = value.strip().lower().rstrip(".")
    if v.startswith("*."):
        v = v[2:].lstrip(".")
    return v


def root_domain(value):
    raw = value.strip().lower().rstrip(".")
    had_wildcard = raw.startswith("*.")
    value = domain(raw)
    if not had_wildcard:
        try:
            ipaddress.ip_address(value)
            return value
        except ValueError:
            pass
    return get_sld(value, strict=True) or value


def normalize_url(value):
    u = urlsplit(value.strip())
    if u.scheme.lower() not in ("http", "https") or not u.hostname:
        raise ValueError("an absolute HTTP(S) URL is required")
    host = u.hostname.lower()
    authority = "[" + host + "]" if ":" in host else host
    if u.port is not None:
        authority += ":" + str(u.port)
    path = "" if u.path == "/" and not u.query else u.path
    return urlunsplit((u.scheme.lower(), authority, path, u.query, u.fragment))


def url_keys(value):
    """Root URL spellings used by current and pre-port Python databases."""
    canonical = normalize_url(value)
    u = urlsplit(canonical)
    if u.path in ("", "/"):
        alternate = urlunsplit((u.scheme, u.netloc, "/" if not u.path else "", u.query, u.fragment))
        return [canonical, alternate]
    return [canonical]


def scope_host(value):
    if not isinstance(value, str):
        raise ValueError("invalid scope domain")
    value = value.strip()
    had_wildcard = False
    if value.startswith("*."):
        value = value[2:].strip()
        had_wildcard = True
    if not value:
        raise ValueError("invalid scope domain")
    u = urlsplit(value if "://" in value else "http:" + value if value.startswith("//") else "http://" + value)
    if not u.hostname:
        raise ValueError("invalid scope domain")
    host = u.hostname.rstrip(".")
    if not had_wildcard and host.startswith("*."):
        host = host[2:]
        had_wildcard = True
    if not host or "*" in host:
        raise ValueError("invalid scope domain")
    is_ip = False
    try:
        addr = str(ipaddress.ip_address(host))
        is_ip = True
    except ValueError:
        addr = None
    if is_ip:
        if had_wildcard:
            raise ValueError("invalid scope domain")
        return addr
    try:
        host = idna.encode(host, uts46=True).decode().lower()
    except idna.IDNAError:
        raise ValueError("invalid scope domain") from None
    if len(host) > 253 or "." not in host or "*" in host:
        raise ValueError("invalid scope domain")
    if get_tld(host, strict=True) == host:
        raise ValueError("public suffix cannot be a scope")
    return host
