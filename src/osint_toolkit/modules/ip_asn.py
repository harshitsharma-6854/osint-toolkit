"""IP address classification, reverse DNS, and RDAP network intelligence."""

from __future__ import annotations

import ipaddress
import socket
import threading
import time

from osint_toolkit.models import Finding, ModuleResult
from osint_toolkit.modules import rdap_whois


def _reverse_dns_with_timeout(ip_str: str, timeout: float = 3.0) -> str | None:
    """Resolve PTR record without blocking indefinitely on slow system resolvers."""
    result: list[str | None] = [None]

    def _lookup() -> None:
        try:
            host, _, _ = socket.gethostbyaddr(ip_str)
            result[0] = host
        except OSError:
            pass

    thread = threading.Thread(target=_lookup, daemon=True)
    thread.start()
    thread.join(timeout=timeout)
    return result[0]


def _classify_ip(ip_obj: ipaddress.IPv4Address | ipaddress.IPv6Address) -> dict[str, object]:
    return {
        "address": str(ip_obj),
        "version": ip_obj.version,
        "is_global": ip_obj.is_global,
        "is_private": ip_obj.is_private,
        "is_loopback": ip_obj.is_loopback,
        "is_multicast": ip_obj.is_multicast,
        "is_reserved": ip_obj.is_reserved,
    }


def run(ip_str: str, *, timeout: float = 10.0) -> ModuleResult:
    """Gather passive intelligence on an IPv4 or IPv6 address."""
    started = time.monotonic()
    ip_obj = ipaddress.ip_address(ip_str)
    classification = _classify_ip(ip_obj)
    findings: list[Finding] = [
        Finding(
            category="ip",
            title="IP Classification",
            value=classification,
        )
    ]
    errors: list[str] = []

    ptr_host = _reverse_dns_with_timeout(str(ip_obj), timeout=min(timeout, 3.0))
    if ptr_host:
        findings.append(
            Finding(category="dns", title="Reverse DNS (PTR)", value=ptr_host)
        )

    rdap_data: dict[str, object] = {}
    if ip_obj.is_global:
        rdap_res = rdap_whois.run_ip(str(ip_obj), timeout=timeout)
        rdap_data = rdap_res.data
        findings.extend(rdap_res.findings)
        errors.extend(rdap_res.errors)
    else:
        findings.append(
            Finding(
                category="network",
                title="Non-Global IP",
                value=str(ip_obj),
                details="Skipped external RDAP lookup because address is private, loopback, or reserved.",
            )
        )

    duration_ms = int((time.monotonic() - started) * 1000)
    status = "partial" if errors and rdap_data else ("error" if errors and ip_obj.is_global and not ptr_host else "ok")
    summary = f"IPv{ip_obj.version} ({'global' if ip_obj.is_global else 'non-global'}); PTR: {ptr_host or 'none'}."

    return ModuleResult(
        module="ip_asn",
        target=str(ip_obj),
        status=status,
        summary=summary,
        data={
            "classification": classification,
            "ptr": ptr_host,
            "rdap": rdap_data,
        },
        findings=findings,
        errors=errors,
        duration_ms=duration_ms,
    )
