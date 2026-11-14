"""Bounded, deterministic scanner parsers. Free text is evidence data only."""

import ipaddress
import json
import os
import re
import stat
import xml.etree.ElementTree as ET
from contextlib import contextmanager
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import urlsplit, urlunsplit

MAX_FILE = 256 << 20
MAX_LINE = 64 << 10
MAX_ITEMS = 50_000
FORMATS = ("nmap-xml", "nuclei-jsonl", "httpx-jsonl", "ffuf-json")


def token(value):
    return value if isinstance(value, str) and re.fullmatch(r"[A-Za-z0-9_.>-]{1,128}", value) else ""


def host(value):
    if not isinstance(value, str):
        return ""
    value = value.strip().lower().rstrip(".")
    try:
        return str(ipaddress.ip_address(value))
    except ValueError:
        return value if re.fullmatch(r"[a-z0-9_.-]{1,253}", value) else ""


def is_ip(value):
    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        return False


def strip_userinfo(raw):
    if not isinstance(raw, str):
        return ""
    match = re.match(r"^(?:[^/?#@:]+:)?//", raw)
    start = match.end() if match else 0
    if not match and any(c in raw for c in "/?#"):
        return raw
    end = min([raw.find(c, start) for c in "/?#" if raw.find(c, start) >= 0] or [len(raw)])
    authority = raw[start:end]
    return raw[:start] + authority.rsplit("@", 1)[-1] + raw[end:]


def url(raw):
    try:
        parsed = urlsplit(raw.strip())
        hostname = host(parsed.hostname)
        if parsed.scheme not in ("http", "https") or not hostname:
            return "", ""
        if parsed.port is not None and not 1 <= parsed.port <= 65535:
            return "", ""
        return urlunsplit(parsed._replace(netloc=parsed.netloc.rsplit("@", 1)[-1])), hostname
    except (AttributeError, ValueError, TypeError):
        return "", ""


def host_of(raw):
    _, hostname = url(raw)
    if hostname:
        return hostname
    if not isinstance(raw, str):
        return ""
    if raw.startswith("[") and "]:" in raw:
        return host(raw[1 : raw.index("]")])
    if raw.count(":") == 1:
        return host(raw.split(":")[0])
    return host(raw)


class LimitedFile:
    def __init__(self, file):
        self.file, self.remaining = file, MAX_FILE

    def read(self, size=-1):
        size = self.remaining if size < 0 else min(size, self.remaining)
        data = self.file.read(size)
        self.remaining -= len(data)
        return data

    def readline(self, size=-1):
        size = self.remaining if size < 0 else min(size, self.remaining)
        data = self.file.readline(size)
        self.remaining -= len(data)
        return data


@contextmanager
def open_output(root, path):
    if not root:
        raise ValueError("no working directory for this run")
    if not isinstance(path, str) or not path.strip():
        raise ValueError("path is required")
    if ".." in Path(path).parts:
        raise ValueError("path must not contain ..")
    base = Path(root).resolve(strict=True)
    candidate = Path(path) if Path(path).is_absolute() else base / path
    resolved = candidate.resolve(strict=True)
    if not resolved.is_relative_to(base):
        raise ValueError("path resolves outside the working directory")
    # Walk the resolved path with no-follow descriptors so a concurrent symlink
    # replacement cannot swap a validated path for a file outside the root.
    descriptors = [os.open(base, os.O_RDONLY | os.O_DIRECTORY)]
    file = None
    try:
        parts = resolved.relative_to(base).parts
        if not parts:
            raise ValueError("path is not a regular file")
        for part in parts[:-1]:
            descriptors.append(os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=descriptors[-1]))
        fd = os.open(parts[-1], os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=descriptors[-1])
        file = os.fdopen(fd, "rb")
        info = os.fstat(file.fileno())
        if not stat.S_ISREG(info.st_mode):
            raise ValueError("path is not a regular file")
        if info.st_size > MAX_FILE:
            raise ValueError("file exceeds the 256 MiB cap")
        yield LimitedFile(file)
    finally:
        if file:
            file.close()
        for fd in reversed(descriptors):
            os.close(fd)


@dataclass
class Scan:
    assets: list = field(default_factory=list)
    facts: list = field(default_factory=list)
    hosts: set = field(default_factory=set)
    urls: set = field(default_factory=set)
    notable: dict = field(default_factory=dict)
    events: int = 0
    ports: int = 0
    skipped: int = 0
    oversized_lines: int = 0
    over_cap: int = 0
    in_scope_not_asset: int = 0
    truncated: bool = False

    def full(self):
        if len(self.assets) + len(self.facts) < MAX_ITEMS:
            return False
        self.over_cap += 1
        self.truncated = True
        return True

    def note(self, kind, value):
        items = self.notable.setdefault(kind, [])
        if len(items) < 20:
            items.append(value)

    def fact(self, summary, detail, source="tool_output"):
        # JSON-quote the whole detail. It is never promoted into model instructions.
        if not isinstance(detail, str):
            detail = json.dumps(detail, ensure_ascii=False, separators=(",", ":"))
        self.facts.append({"summary": summary, "detail": json.dumps(detail, ensure_ascii=False), "source": source})

    def summary(self):
        return {
            **{
                k: getattr(self, k)
                for k in (
                    "events",
                    "ports",
                    "skipped",
                    "oversized_lines",
                    "over_cap",
                    "truncated",
                    "notable",
                )
            },
            "hosts": len(self.hosts),
            "urls": len(self.urls),
        }


def json_lines(file, scan, consumer):
    while line := file.readline(MAX_LINE + 1):
        if len(line) > MAX_LINE:
            while not line.endswith(b"\n") and (line := file.readline(MAX_LINE + 1)):
                pass
            scan.oversized_lines += 1
            continue
        if not line.strip():
            continue
        if scan.full():
            continue
        try:
            data = json.loads(line)
            if not isinstance(data, dict):
                raise ValueError()
            consumer(scan, data)
        except (ValueError, TypeError, AttributeError):
            scan.skipped += 1
            if not line.endswith(b"\n"):
                scan.truncated = True


def typed(data, strings=(), ints=(), arrays=()):
    if any(k in data and not isinstance(data[k], str) for k in strings):
        raise ValueError("invalid string field")
    if any(k in data and type(data[k]) is not int for k in ints):
        raise ValueError("invalid integer field")
    if any(
        k in data and (not isinstance(data[k], list) or any(not isinstance(v, str) for v in data[k])) for k in arrays
    ):
        raise ValueError("invalid array field")


def bbot(scan, data):
    typed(data, ("type", "host", "url", "module", "module_sequence"), ("scope_distance", "port"))
    typ, hostname = token(data.get("type")), host(data.get("host"))
    distance = data.get("scope_distance", -1)
    scan.events += 1
    if distance != 0:
        summary = f"bbot {typ or 'untyped'} event, scope_distance {distance if distance >= 0 else 'missing'}: third-party intel, not in scope"
        if hostname:
            summary += f" (host {hostname})"
        detail = data.get("data")
        if detail is None:
            detail = data.get("data_json", "")
        scan.fact(summary, detail, "third_party_intel")
        return
    item = None
    if hostname:
        if typ == "DNS_NAME" and not is_ip(hostname):
            item = {"type": "subdomain", "domain": hostname}
        elif typ == "IP_ADDRESS" and is_ip(hostname):
            item = {"type": "ip", "ip": hostname}
        elif typ == "OPEN_TCP_PORT" and 0 < data.get("port", 0) <= 65535:
            item = {"type": "service", "port": data["port"], "ip" if is_ip(hostname) else "domain": hostname}
        elif typ == "URL":
            address, url_host = url(data.get("url", ""))
            if address and url_host == hostname:
                item = {"type": "service", "url": address}
    if item:
        scan.assets.append(item)
    else:
        scan.in_scope_not_asset += 1


def nuclei(scan, data):
    typed(data, ("template-id", "host", "matched-at", "matcher-name"), arrays=("extracted-results",))
    info = data.get("info", {})
    typed(info, ("name", "severity"))
    hostname = host_of(data.get("host", "")) or host_of(data.get("matched-at", ""))
    template = token(data.get("template-id"))
    if not hostname or not template:
        raise ValueError()
    severity = info.get("severity", "").lower()
    if severity not in ("info", "low", "medium", "high", "critical"):
        severity = "unknown"
    scan.events += 1
    scan.hosts.add(hostname)
    address, _ = url(data.get("host", ""))
    matched, _ = url(data.get("matched-at", ""))
    if matched:
        scan.urls.add(matched)
    scan.assets.append(
        {"type": "service", "url": address}
        if address
        else {"type": "ip", "ip": hostname}
        if is_ip(hostname)
        else {"type": "subdomain", "domain": hostname}
    )
    scan.note("results", f"{template} ({severity}) on {hostname}")
    scan.fact(
        f"nuclei: template {template} (severity {severity}) matched on {hostname}; unverified scanner result",
        {
            "name": info.get("name", ""),
            "host": strip_userinfo(data.get("host", "")),
            "matched_at": strip_userinfo(data.get("matched-at", "")),
            "matcher_name": data.get("matcher-name", ""),
            "extracted_results": data.get("extracted-results", []),
        },
    )


def httpx(scan, data):
    typed(data, ("url", "title", "webserver", "host", "ip"), ("status_code", "content_length"), ("tech",))
    address, hostname = url(data.get("url"))
    if not address:
        raise ValueError()
    scan.events += 1
    scan.hosts.add(hostname)
    scan.urls.add(address)
    status = data.get("status_code", 0)
    item = {
        "type": "service",
        "url": address,
        "page_title": data.get("title", ""),
        "technologies": data.get("tech", []),
    }
    for name in ("ip", "host"):
        if is_ip(data.get(name, "")):
            item["ip"] = host(data[name])
            break
    if status > 0:
        item["status_code"] = status
    if data.get("content_length", 0) > 0:
        item["content_length"] = data["content_length"]
    scan.assets.append(item)
    scan.note("urls", f"{address} {status}")
    scan.fact(
        f"httpx: {address} responded with status {status}",
        {
            **{k: data.get(k) for k in ("title", "tech", "webserver", "content_length", "ip", "tls")},
            "host": strip_userinfo(data.get("host", "")),
        },
    )


def ffuf(scan, data):
    typed(data, ("url", "redirectlocation"), ("status", "length", "words", "lines"))
    address, hostname = url(data.get("url"))
    if not address:
        raise ValueError()
    scan.events += 1
    scan.hosts.add(hostname)
    scan.urls.add(address)
    status, length = data.get("status", 0), data.get("length", 0)
    item = {"type": "service", "url": address}
    if status > 0:
        item["status_code"] = status
    if length > 0:
        item["content_length"] = length
    scan.assets.append(item)
    scan.note("urls", f"{address} {status}")
    scan.fact(
        f"ffuf: {address} returned status {status}, {length} bytes, {data.get('words', 0)} words, {data.get('lines', 0)} lines",
        {"input": data.get("input"), "redirectlocation": strip_userinfo(data.get("redirectlocation", ""))},
    )


class JSONStream:
    """Incremental raw decoder; only one result (or skipped property) is buffered."""

    def __init__(self, file):
        import codecs

        self.file, self.buffer, self.eof = file, "", False
        self.utf8 = codecs.getincrementaldecoder("utf-8")()

    def fill(self, size=8192):
        data = self.file.read(size)
        self.eof = not data
        self.buffer += self.utf8.decode(data, final=self.eof)

    def peek(self):
        self.buffer = self.buffer.lstrip()
        while not self.buffer and not self.eof:
            self.fill()
            self.buffer = self.buffer.lstrip()
        return self.buffer[:1]

    def expect(self, char):
        if self.peek() != char:
            raise ValueError("invalid JSON structure")
        self.buffer = self.buffer[1:]

    def value(self):
        self.peek()
        while True:
            try:
                value, end = json.JSONDecoder().raw_decode(self.buffer)
                if end == len(self.buffer) and not self.eof:
                    self.fill()
                    continue
                self.buffer = self.buffer[end:]
                return value
            except json.JSONDecodeError:
                if self.eof:
                    raise ValueError("truncated JSON") from None
                self.fill(max(8192, len(self.buffer)))


def read_ffuf(file, scan):
    stream = JSONStream(file)
    stream.expect("{")
    try:
        while stream.peek() != "}":
            key = stream.value()
            stream.expect(":")
            if key != "results":
                stream.value()
            else:
                stream.expect("[")
                while stream.peek() != "]":
                    data = stream.value()
                    if not scan.full():
                        try:
                            if not isinstance(data, dict):
                                raise ValueError()
                            ffuf(scan, data)
                        except (ValueError, TypeError, AttributeError):
                            scan.skipped += 1
                    if stream.peek() != "]":
                        stream.expect(",")
                stream.expect("]")
            if stream.peek() != "}":
                stream.expect(",")
        stream.expect("}")
    except (ValueError, UnicodeError):
        scan.truncated = True


def nmap_host(scan, node):
    if node.find("status") is None or node.find("status").get("state") != "up" or scan.full():
        return
    ips = [a.get("addr", "") for a in node.findall("address") if a.get("addrtype") in ("ipv4", "ipv6")]
    ip = next((host(a) for a in ips if is_ip(a)), "")
    if not ip:
        scan.skipped += 1
        return
    scan.hosts.add(ip)
    names = [dict(n.attrib) for n in node.findall("hostnames/hostname")]
    bound = [
        host(n.get("name", ""))
        for n in names
        if n.get("type") == "user" and host(n.get("name", "")) and not is_ip(n["name"])
    ]
    ports, open_ports, labels = [], [], []
    for p in node.findall("ports/port"):
        try:
            number = int(p.get("portid", "0"))
        except ValueError:
            continue
        proto = p.get("protocol")
        if (
            not 1 <= number <= 65535
            or proto not in ("tcp", "udp", "sctp")
            or p.find("state") is None
            or p.find("state").get("state") != "open"
        ):
            continue
        svc = p.find("service")
        props = dict(svc.attrib) if svc is not None else {}
        name = token(props.get("name")) or "unknown"
        label = f"{number}/{proto}"
        labels.append(label)
        open_ports.append({"port": number, "service": name})
        ports.append({"port": label, **props, "cpe": [c.text for c in svc.findall("cpe")] if svc is not None else []})
        scan.ports += 1
        scan.note("ports", f"{ip} {label} {name}")
        scheme = (
            "https"
            if name in ("https", "https-alt")
            or (name in ("http", "http-alt", "http-proxy") and props.get("tunnel") == "ssl")
            else "http"
            if name in ("http", "http-alt", "http-proxy")
            else ""
        )
        if scheme and proto == "tcp":
            address = f"{scheme}://{'[' + ip + ']' if ':' in ip else ip}:{number}"
            scan.urls.add(address)
            scan.note("urls", address)
            scan.assets.append({"type": "service", "url": address, "ip": ip})
        else:
            scan.assets.append({"type": "service", "ip": ip, "port": number, "service_name": name})
    scan.assets.append({"type": "ip", "ip": ip, "bound_domains": bound, "open_ports": open_ports})
    scan.note("hosts", f"{ip} ({len(labels)} open ports)")
    summary = f"nmap: host {ip} has {len(labels)} open ports: " + ", ".join(labels[:50])
    if len(labels) > 50:
        summary += f" and {len(labels) - 50} more"
    scan.fact(
        summary,
        {"ip": ip, "hostnames": names, "ports": ports, "os": [dict(n.attrib) for n in node.findall("os/osmatch")]},
    )


def read_nmap(file, scan):
    parser = ET.XMLPullParser(("start", "end"))
    root = None
    tail = b""
    try:
        while chunk := file.read(65536):
            if b"<!ENTITY" in (tail + chunk).upper():
                raise ValueError("XML entity declarations are not supported")
            tail = chunk[-16:]
            parser.feed(chunk)
            for event, node in parser.read_events():
                if root is None and event == "start":
                    if node.tag != "nmaprun":
                        raise ValueError("no nmaprun root")
                    root = node
                if event == "end" and node.tag == "host":
                    scan.events += 1
                    nmap_host(scan, node)
                    node.clear()
                    if root is not None:
                        root.clear()
        parser.close()
        if root is None:
            raise ValueError("no nmaprun root")
    except ET.ParseError:
        if not scan.events:
            raise ValueError("invalid nmap XML") from None
        scan.truncated = True


def parse(file, format):
    scan = Scan()
    if format in ("bbot", "nuclei-jsonl", "httpx-jsonl"):
        json_lines(file, scan, {"bbot": bbot, "nuclei-jsonl": nuclei, "httpx-jsonl": httpx}[format])
    elif format == "ffuf-json":
        read_ffuf(file, scan)
    elif format == "nmap-xml":
        read_nmap(file, scan)
    else:
        raise ValueError("format must be one of " + ", ".join(FORMATS))
    return scan
