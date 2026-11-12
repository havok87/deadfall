from __future__ import annotations

import asyncio
import logging
from dataclasses import dataclass

import dns.resolver

log = logging.getLogger("deadfall.enrich")


@dataclass
class DNSResult:
    domain: str
    record_type: str
    values: list[str]
    root_domain: str = ""


async def resolve(domain: str, record_types: list[str] | None = None) -> list[DNSResult]:
    if record_types is None:
        record_types = ["A", "AAAA", "CNAME", "MX", "NS", "TXT"]

    results = []
    resolver = dns.resolver.Resolver()
    resolver.timeout = 5
    resolver.lifetime = 10

    for rtype in record_types:
        try:
            answers = resolver.resolve(domain, rtype)
            values = [str(rdata) for rdata in answers]
            results.append(DNSResult(domain=domain, record_type=rtype, values=values))
        except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer, dns.resolver.NoNameservers):
            continue
        except Exception:
            log.debug("DNS resolve %s %s failed", domain, rtype, exc_info=True)
            continue

    return results


async def async_resolve(domain: str, record_types: list[str] | None = None) -> list[DNSResult]:
    return await asyncio.to_thread(resolve_sync, domain, record_types)


def resolve_sync(domain: str, record_types: list[str] | None = None) -> list[DNSResult]:
    if record_types is None:
        record_types = ["A", "AAAA", "CNAME", "MX", "NS", "TXT"]

    results = []
    resolver = dns.resolver.Resolver()
    resolver.timeout = 5
    resolver.lifetime = 10

    for rtype in record_types:
        try:
            answers = resolver.resolve(domain, rtype)
            values = [str(rdata) for rdata in answers]
            results.append(DNSResult(domain=domain, record_type=rtype, values=values))
        except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer, dns.resolver.NoNameservers):
            continue
        except Exception:
            log.debug("DNS resolve %s %s failed", domain, rtype, exc_info=True)
            continue

    return results


def extract_root_domain(domain: str) -> str:
    parts = domain.rstrip(".").split(".")
    if len(parts) <= 2:
        return domain
    return ".".join(parts[-2:])
