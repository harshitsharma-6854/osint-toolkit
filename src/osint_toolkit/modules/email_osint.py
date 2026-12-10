"""Passive email & mail-provider OSINT analysis."""

from __future__ import annotations

import hashlib
import time

from osint_toolkit.http_client import fetch_url
from osint_toolkit.models import Finding, ModuleResult
from osint_toolkit.modules import dns_recon
from osint_toolkit.validators import validate_email

PROVIDER_PATTERNS = (
    ("google.com", "Google Workspace / Gmail"),
    ("googlemail.com", "Google Workspace / Gmail"),
    ("outlook.com", "Microsoft 365 / Exchange Online"),
    ("protection.outlook.com", "Microsoft 365 / Exchange Online"),
    ("protonmail.ch", "Proton Mail"),
    ("proton.ch", "Proton Mail"),
    ("zoho.", "Zoho Mail"),
    ("mimecast.com", "Mimecast Secure Email Gateway"),
    ("pphosted.com", "Proofpoint"),
    ("yahoodns.net", "Yahoo Mail"),
    ("icloud.com", "Apple iCloud Mail"),
    ("fastmail.com", "Fastmail"),
)


def detect_mail_provider(mx_records: list[str]) -> str:
    """Infer the email hosting provider from MX hostnames."""
    joined = " ".join(mx_records).lower()
    for needle, label in PROVIDER_PATTERNS:
        if needle in joined:
            return label
    return "Custom / Unidentified" if mx_records else "No MX Records"


def run(raw_email: str, *, check_gravatar: bool = True, timeout: float = 8.0) -> ModuleResult:
    """Analyze an email address's domain mail posture and public Gravatar presence."""
    started = time.monotonic()
    email, domain = validate_email(raw_email)
    local_part = email.split("@", 1)[0]

    dns_res = dns_recon.run(domain, timeout=timeout)
    mx_records = dns_res.data.get("records", {}).get("MX", [])
    provider = detect_mail_provider(mx_records)

    findings: list[Finding] = [
        Finding(
            category="email",
            title="Parsed Address",
            value={"email": email, "local_part": local_part, "domain": domain},
        ),
        Finding(
            category="email",
            title="Mail Provider (via MX)",
            value=provider,
        ),
    ]
    for f in dns_res.findings:
        if f.category == "email-security":
            findings.append(f)

    gravatar_exists: bool | None = None
    gravatar_hash = hashlib.sha256(email.encode("utf-8")).hexdigest()
    if check_gravatar:
        resp = fetch_url(
            f"https://www.gravatar.com/avatar/{gravatar_hash}?d=404",
            method="HEAD",
            timeout=timeout,
        )
        if resp.status == 200:
            gravatar_exists = True
            findings.append(
                Finding(
                    category="email-osint",
                    title="Public Gravatar Profile",
                    value=f"https://www.gravatar.com/avatar/{gravatar_hash}",
                    details="A public Gravatar avatar is linked to this email hash.",
                )
            )
        elif resp.status == 404:
            gravatar_exists = False

    duration_ms = int((time.monotonic() - started) * 1000)
    return ModuleResult(
        module="email_osint",
        target=email,
        status=dns_res.status,
        summary=f"Domain {domain} uses {provider}; Gravatar: {gravatar_exists}.",
        data={
            "email": email,
            "domain": domain,
            "mx_records": mx_records,
            "mail_provider": provider,
            "gravatar_sha256": gravatar_hash,
            "gravatar_exists": gravatar_exists,
        },
        findings=findings,
        errors=dns_res.errors,
        duration_ms=duration_ms,
    )
