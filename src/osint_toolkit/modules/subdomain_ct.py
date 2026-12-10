"""Passive subdomain discovery via Certificate Transparency & passive host logs."""

from __future__ import annotations

import socket
import time
import urllib.parse
from concurrent.futures import ThreadPoolExecutor, as_completed

from osint_toolkit.http_client import fetch_json, fetch_url
from osint_toolkit.models import Finding, ModuleResult

CERTSPOTTER_URL = "https://api.certspotter.com/v1/issuances"
CRT_SH_URL = "https://crt.sh/"
HACKERTARGET_URL = "https://api.hackertarget.com/hostsearch/"


def _filter_hostnames(candidates: list[str], domain: str) -> list[str]:
    """Normalize, deduplicate, and scope hostnames to the target domain."""
    target = domain.lower()
    suffix = f".{target}"
    found: set[str] = set()

    for raw in candidates:
        host = raw.strip().lower().lstrip("*.")
        if not host or " " in host:
            continue
        if host == target or host.endswith(suffix):
            found.add(host)

    return sorted(found)


def extract_subdomains_from_entries(entries: list[dict], domain: str) -> list[str]:
    """Deduplicate and normalize subdomain names from crt.sh JSON entries."""
    candidates: list[str] = []
    for entry in entries:
        if not isinstance(entry, dict):
            continue
        raw_names = str(entry.get("name_value", ""))
        candidates.extend(raw_names.splitlines())
    return _filter_hostnames(candidates, domain)


def extract_subdomains_from_certspotter(entries: list[dict], domain: str) -> list[str]:
    """Deduplicate and normalize subdomain names from CertSpotter JSON entries."""
    candidates: list[str] = []
    for entry in entries:
        if not isinstance(entry, dict):
            continue
        dns_names = entry.get("dns_names") or []
        if isinstance(dns_names, list):
            candidates.extend(str(name) for name in dns_names)
    return _filter_hostnames(candidates, domain)


def extract_subdomains_from_hackertarget(body: str, domain: str) -> list[str]:
    """Parse 'hostname,ip' lines from HackerTarget hostsearch output."""
    candidates: list[str] = []
    for line in body.splitlines():
        host = line.split(",", 1)[0].strip()
        if host:
            candidates.append(host)
    return _filter_hostnames(candidates, domain)


def _query_certspotter(domain: str, timeout: float) -> tuple[list[str] | None, str | None]:
    query = urllib.parse.urlencode(
        {
            "domain": domain,
            "include_subdomains": "true",
            "expand": "dns_names",
        }
    )
    data, err = fetch_json(f"{CERTSPOTTER_URL}?{query}", timeout=timeout, max_bytes=10_000_000)
    if err:
        return None, f"certspotter: {err}"
    if not isinstance(data, list):
        return None, "certspotter: unexpected response format"
    return extract_subdomains_from_certspotter(data, domain), None


def _query_crt_sh(domain: str, timeout: float) -> tuple[list[str] | None, str | None]:
    query = urllib.parse.urlencode({"q": f"%.{domain}", "output": "json"})
    data, err = fetch_json(f"{CRT_SH_URL}?{query}", timeout=timeout, max_bytes=15_000_000)
    if err:
        return None, f"crt.sh: {err}"
    if not isinstance(data, list):
        return None, "crt.sh: unexpected response format"
    return extract_subdomains_from_entries(data, domain), None


def _query_hackertarget(domain: str, timeout: float) -> tuple[list[str] | None, str | None]:
    query = urllib.parse.urlencode({"q": domain})
    resp = fetch_url(f"{HACKERTARGET_URL}?{query}", timeout=timeout, max_bytes=2_000_000)
    if resp.error or resp.status >= 400:
        return None, f"hackertarget: {resp.error or f'HTTP {resp.status}'}"
    text = resp.text().strip()
    if not text or text.lower().startswith("error ") or "api count exceeded" in text.lower():
        return None, f"hackertarget: {text or 'empty response'}"
    return extract_subdomains_from_hackertarget(text, domain), None


def _resolve_host(host: str) -> tuple[str, list[str]]:
    try:
        infos = socket.getaddrinfo(host, None)
        ips = sorted({info[4][0] for info in infos})
        return host, ips
    except OSError:
        return host, []


def run(
    domain: str,
    *,
    resolve: bool = False,
    max_resolve: int = 50,
    timeout: float = 15.0,
) -> ModuleResult:
    """Query Certificate Transparency logs (CertSpotter -> crt.sh -> HackerTarget fallback)."""
    started = time.monotonic()
    errors: list[str] = []
    sources_used: list[str] = []
    merged: set[str] = set()
    any_success = False

    # 1. Try CertSpotter (fast CT log API)
    cs_hosts, cs_err = _query_certspotter(domain, timeout=min(timeout, 12.0))
    if cs_err:
        errors.append(cs_err)
    elif cs_hosts is not None:
        any_success = True
        sources_used.append("certspotter")
        merged.update(cs_hosts)

    # 2. Fall back to crt.sh if CertSpotter failed or returned zero entries
    if not merged:
        crt_hosts, crt_err = _query_crt_sh(domain, timeout=timeout)
        if crt_err:
            errors.append(crt_err)
        elif crt_hosts is not None:
            any_success = True
            sources_used.append("crt.sh")
            merged.update(crt_hosts)

    # 3. Fall back to HackerTarget passive hostsearch if CT APIs failed or returned zero
    if not merged:
        ht_hosts, ht_err = _query_hackertarget(domain, timeout=min(timeout, 10.0))
        if ht_err:
            errors.append(ht_err)
        elif ht_hosts is not None:
            any_success = True
            sources_used.append("hackertarget")
            merged.update(ht_hosts)

    if not any_success:
        return ModuleResult(
            module="subdomain_ct",
            target=domain,
            status="error",
            summary="All passive subdomain sources failed.",
            errors=errors,
            duration_ms=int((time.monotonic() - started) * 1000),
        )

    subdomains = sorted(merged)
    resolved: dict[str, list[str]] = {}

    if resolve and subdomains:
        targets = subdomains[:max_resolve]
        with ThreadPoolExecutor(max_workers=10) as pool:
            futures = [pool.submit(_resolve_host, host) for host in targets]
            for fut in as_completed(futures):
                host, ips = fut.result()
                if ips:
                    resolved[host] = ips

    findings = [
        Finding(
            category="subdomains",
            title="Discovered Subdomains (CT / Passive Logs)",
            value=subdomains,
            severity="info",
            details=(
                f"Total unique hostnames observed: {len(subdomains)} "
                f"(source: {', '.join(sources_used)})"
            ),
        )
    ]
    if resolved:
        findings.append(
            Finding(
                category="subdomains",
                title="Resolvable Subdomains",
                value=resolved,
                severity="info",
                details=f"Resolved {len(resolved)} of {min(len(subdomains), max_resolve)} checked hosts.",
            )
        )

    duration_ms = int((time.monotonic() - started) * 1000)
    status = "partial" if errors and not subdomains else "ok"
    return ModuleResult(
        module="subdomain_ct",
        target=domain,
        status=status,
        summary=(
            f"Discovered {len(subdomains)} unique hostname(s) via {', '.join(sources_used)}."
        ),
        data={
            "count": len(subdomains),
            "sources": sources_used,
            "subdomains": subdomains,
            "resolved": resolved,
        },
        findings=findings,
        errors=errors if status != "ok" else [],
        duration_ms=duration_ms,
    )
