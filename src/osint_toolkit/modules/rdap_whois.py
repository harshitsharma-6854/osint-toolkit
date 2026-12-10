"""RDAP registration lookup for domains and IP addresses."""

from __future__ import annotations

import time
from typing import Any

from osint_toolkit.http_client import fetch_json
from osint_toolkit.models import Finding, ModuleResult

RDAP_DOMAIN_URL = "https://rdap.org/domain/{domain}"
RDAP_IP_URL = "https://rdap.org/ip/{ip}"


def _extract_entities(entities: list[dict[str, Any]]) -> list[dict[str, str]]:
    """Extract readable entity names and roles from RDAP entities."""
    parsed: list[dict[str, str]] = []
    for entity in entities:
        roles = [str(r) for r in entity.get("roles", [])]
        name = ""
        vcard = entity.get("vcardArray")
        if isinstance(vcard, list) and len(vcard) == 2 and isinstance(vcard[1], list):
            for prop in vcard[1]:
                if isinstance(prop, list) and len(prop) >= 4 and prop[0] == "fn":
                    name = str(prop[3])
                    break
        if not name:
            name = str(entity.get("handle") or entity.get("ldhName") or "Unknown")
        parsed.append({"name": name, "roles": ", ".join(roles) if roles else "unspecified"})
    return parsed


def _parse_events(events: list[dict[str, Any]]) -> dict[str, str]:
    out: dict[str, str] = {}
    for ev in events:
        action = ev.get("eventAction")
        date = ev.get("eventDate")
        if action and date:
            out[str(action)] = str(date)
    return out


def run_domain(domain: str, *, timeout: float = 10.0) -> ModuleResult:
    """Query RDAP registration metadata for a domain."""
    started = time.monotonic()
    data, err = fetch_json(RDAP_DOMAIN_URL.format(domain=domain), timeout=timeout)
    duration_ms = int((time.monotonic() - started) * 1000)

    if err or not isinstance(data, dict):
        return ModuleResult(
            module="rdap_whois",
            target=domain,
            status="error",
            summary="RDAP domain lookup failed.",
            errors=[err or "No RDAP data returned"],
            duration_ms=duration_ms,
        )

    events = _parse_events(data.get("events", []))
    nameservers = [
        str(ns.get("ldhName")).lower()
        for ns in data.get("nameservers", [])
        if isinstance(ns, dict) and ns.get("ldhName")
    ]
    entities = _extract_entities(data.get("entities", []))
    statuses = [str(s) for s in data.get("status", [])]

    registrar = next(
        (e["name"] for e in entities if "registrar" in e["roles"].lower()),
        None,
    )

    findings = [
        Finding(category="rdap", title="Registrar", value=registrar or "Unknown"),
        Finding(category="rdap", title="Registration Dates", value=events),
        Finding(category="rdap", title="Domain Statuses", value=statuses),
        Finding(category="rdap", title="RDAP Nameservers", value=nameservers),
    ]

    summary = f"Registrar: {registrar or 'Unknown'}; registered {events.get('registration', 'unknown')}."
    return ModuleResult(
        module="rdap_whois",
        target=domain,
        status="ok",
        summary=summary,
        data={
            "handle": data.get("handle"),
            "ldhName": data.get("ldhName"),
            "registrar": registrar,
            "events": events,
            "status": statuses,
            "nameservers": nameservers,
            "entities": entities,
        },
        findings=findings,
        duration_ms=duration_ms,
    )


def run_ip(ip: str, *, timeout: float = 10.0) -> ModuleResult:
    """Query RDAP network block and organization details for an IP address."""
    started = time.monotonic()
    data, err = fetch_json(RDAP_IP_URL.format(ip=ip), timeout=timeout)
    duration_ms = int((time.monotonic() - started) * 1000)

    if err or not isinstance(data, dict):
        return ModuleResult(
            module="rdap_whois",
            target=ip,
            status="error",
            summary="RDAP IP lookup failed.",
            errors=[err or "No RDAP data returned"],
            duration_ms=duration_ms,
        )

    entities = _extract_entities(data.get("entities", []))
    events = _parse_events(data.get("events", []))
    cidr = None
    cidrs = data.get("cidr0_cidrs")
    if isinstance(cidrs, list) and cidrs:
        first = cidrs[0]
        prefix = first.get("v4prefix") or first.get("v6prefix")
        length = first.get("length")
        if prefix is not None and length is not None:
            cidr = f"{prefix}/{length}"

    net_info = {
        "name": data.get("name"),
        "handle": data.get("handle"),
        "cidr": cidr,
        "country": data.get("country"),
        "type": data.get("type"),
        "startAddress": data.get("startAddress"),
        "endAddress": data.get("endAddress"),
        "events": events,
        "entities": entities,
    }

    findings = [
        Finding(category="network", title="Network Block", value=cidr or data.get("handle")),
        Finding(category="network", title="Network Name", value=data.get("name")),
        Finding(category="network", title="Country", value=data.get("country")),
        Finding(category="network", title="Entities", value=entities),
    ]

    return ModuleResult(
        module="rdap_whois",
        target=ip,
        status="ok",
        summary=f"Network {data.get('name') or 'unknown'} ({cidr or data.get('handle') or 'no CIDR'}).",
        data=net_info,
        findings=findings,
        duration_ms=duration_ms,
    )
