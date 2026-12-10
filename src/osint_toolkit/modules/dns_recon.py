"""DNS & mail-security posture reconnaissance via DNS-over-HTTPS (DoH)."""

from __future__ import annotations

import socket
import time
import urllib.parse
from typing import Any

from osint_toolkit.http_client import fetch_json
from osint_toolkit.models import Finding, ModuleResult

DOH_ENDPOINTS = (
    "https://cloudflare-dns.com/dns-query",
    "https://dns.google/resolve",
)
RECORD_TYPES = ("A", "AAAA", "MX", "NS", "TXT", "SOA", "CAA")


def _query_doh(name: str, rtype: str, timeout: float = 8.0) -> tuple[list[str], str | None]:
    """Query public DNS-over-HTTPS JSON resolvers with fallback."""
    params = urllib.parse.urlencode({"name": name, "type": rtype})
    last_err: str | None = None

    for base in DOH_ENDPOINTS:
        data, err = fetch_json(
            f"{base}?{params}",
            headers={"Accept": "application/dns-json"},
            timeout=timeout,
        )
        if err:
            last_err = err
            continue
        if not isinstance(data, dict):
            last_err = "Unexpected DoH payload"
            continue
        answers = data.get("Answer") or []
        values = [str(item.get("data", "")).strip() for item in answers if item.get("data")]
        return values, None

    return [], last_err


def _analyze_mail_posture(txt_records: list[str], dmarc_records: list[str]) -> list[Finding]:
    """Analyze SPF and DMARC records for email spoofing resilience."""
    findings: list[Finding] = []
    spf_records = [r.strip('"') for r in txt_records if "v=spf1" in r.lower()]

    if not spf_records:
        findings.append(
            Finding(
                category="email-security",
                title="Missing SPF Record",
                value=None,
                severity="medium",
                details="No SPF TXT record found; domain may be easier to spoof.",
            )
        )
    else:
        spf = spf_records[0]
        severity = "info"
        details = "SPF record configured."
        if "+all" in spf:
            severity = "high"
            details = "SPF uses +all, permitting any server to send mail for this domain."
        elif "~all" in spf:
            severity = "low"
            details = "SPF uses SoftFail (~all) rather than strict Fail (-all)."
        findings.append(
            Finding(
                category="email-security",
                title="SPF Record",
                value=spf,
                severity=severity,
                details=details,
            )
        )

    cleaned_dmarc = [r.strip('"') for r in dmarc_records if "v=dmarc1" in r.lower()]
    if not cleaned_dmarc:
        findings.append(
            Finding(
                category="email-security",
                title="Missing DMARC Record",
                value=None,
                severity="medium",
                details="No _dmarc TXT record found.",
            )
        )
    else:
        dmarc = cleaned_dmarc[0]
        lower = dmarc.lower()
        severity = "info"
        details = "DMARC policy active."
        if "p=none" in lower:
            severity = "low"
            details = "DMARC policy is monitoring-only (p=none)."
        findings.append(
            Finding(
                category="email-security",
                title="DMARC Record",
                value=dmarc,
                severity=severity,
                details=details,
            )
        )

    return findings


def run(domain: str, *, timeout: float = 8.0) -> ModuleResult:
    """Collect DNS records and mail security posture for a domain."""
    started = time.monotonic()
    records: dict[str, list[str]] = {}
    errors: list[str] = []
    findings: list[Finding] = []

    for rtype in RECORD_TYPES:
        vals, err = _query_doh(domain, rtype, timeout=timeout)
        if err:
            errors.append(f"{rtype}: {err}")
        if vals:
            records[rtype] = vals
            findings.append(
                Finding(
                    category="dns",
                    title=f"{rtype} Records",
                    value=vals,
                    severity="info",
                )
            )

    # Fallback local resolver if DoH returned no A/AAAA records
    if "A" not in records and "AAAA" not in records:
        try:
            infos = socket.getaddrinfo(domain, None)
            ips = sorted({info[4][0] for info in infos})
            if ips:
                records["RESOLVED_LOCAL"] = ips
                findings.append(
                    Finding(
                        category="dns",
                        title="System Resolver IPs",
                        value=ips,
                        severity="info",
                    )
                )
        except OSError as exc:
            errors.append(f"System resolver: {exc}")

    dmarc_vals, dmarc_err = _query_doh(f"_dmarc.{domain}", "TXT", timeout=timeout)
    if dmarc_err:
        errors.append(f"DMARC: {dmarc_err}")
    if dmarc_vals:
        records["DMARC"] = dmarc_vals

    findings.extend(_analyze_mail_posture(records.get("TXT", []), dmarc_vals))

    if "CAA" not in records:
        findings.append(
            Finding(
                category="dns",
                title="No CAA Record",
                value=None,
                severity="low",
                details="No Certificate Authority Authorization (CAA) record restricts TLS issuance.",
            )
        )

    status = "ok"
    if errors and not records:
        status = "error"
    elif errors:
        status = "partial"

    summary = f"Collected {sum(len(v) for v in records.values())} DNS record(s) across {len(records)} type(s)."
    duration_ms = int((time.monotonic() - started) * 1000)

    data: dict[str, Any] = {"records": records}
    return ModuleResult(
        module="dns_recon",
        target=domain,
        status=status,
        summary=summary,
        data=data,
        findings=findings,
        errors=errors,
        duration_ms=duration_ms,
    )
