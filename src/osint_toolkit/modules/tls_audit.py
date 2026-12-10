"""TLS protocol version, cipher suite, and certificate auditor."""

from __future__ import annotations

import socket
import ssl
import time
from datetime import datetime, timezone
from typing import Any

from osint_toolkit.models import Finding, ModuleResult

_PROTOCOL_CANDIDATES: list[tuple[str, ssl.TLSVersion]] = [
    ("TLSv1.3", ssl.TLSVersion.TLSv1_3),
    ("TLSv1.2", ssl.TLSVersion.TLSv1_2),
]
if hasattr(ssl.TLSVersion, "TLSv1_1"):
    _PROTOCOL_CANDIDATES.append(("TLSv1.1", ssl.TLSVersion.TLSv1_1))
if hasattr(ssl.TLSVersion, "TLSv1"):
    _PROTOCOL_CANDIDATES.append(("TLSv1.0", ssl.TLSVersion.TLSv1))


def _probe_tls_version(
    hostname: str,
    port: int,
    version: ssl.TLSVersion,
    *,
    timeout: float,
) -> tuple[bool, str | None]:
    """Attempt a handshake pinned to a specific TLS version."""
    ctx = ssl.create_default_context()
    try:
        ctx.minimum_version = version
        ctx.maximum_version = version
    except ValueError:
        return False, None

    try:
        with socket.create_connection((hostname, port), timeout=timeout) as sock:
            with ctx.wrap_socket(sock, server_hostname=hostname) as ssock:
                cipher = ssock.cipher()
                return True, cipher[0] if cipher else None
    except (ssl.SSLError, OSError, ValueError):
        return False, None


def _read_cert_details(hostname: str, port: int, *, timeout: float) -> tuple[dict[str, Any], str | None]:
    ctx = ssl.create_default_context()
    try:
        with socket.create_connection((hostname, port), timeout=timeout) as sock:
            with ctx.wrap_socket(sock, server_hostname=hostname) as ssock:
                cert = ssock.getpeercert() or {}
                cipher = ssock.cipher()
                version = ssock.version()
    except Exception as exc:
        return {}, str(exc)

    subject = dict(x[0] for x in cert.get("subject", ()))
    issuer = dict(x[0] for x in cert.get("issuer", ()))
    sans = [val for kind, val in cert.get("subjectAltName", ()) if kind == "DNS"]

    not_after_raw = cert.get("notAfter")
    days_remaining: int | None = None
    if isinstance(not_after_raw, str):
        try:
            exp = datetime.strptime(not_after_raw, "%b %d %H:%M:%S %Y %Z").replace(
                tzinfo=timezone.utc
            )
            days_remaining = (exp - datetime.now(timezone.utc)).days
        except ValueError:
            pass

    return {
        "default_version": version,
        "default_cipher": cipher[0] if cipher else None,
        "cipher_bits": cipher[2] if cipher and len(cipher) > 2 else None,
        "subject_cn": subject.get("commonName"),
        "issuer_cn": issuer.get("commonName"),
        "issuer_org": issuer.get("organizationName"),
        "not_before": cert.get("notBefore"),
        "not_after": not_after_raw,
        "days_remaining": days_remaining,
        "sans": sans[:50],
    }, None


def run(hostname: str, *, port: int = 443, timeout: float = 8.0) -> ModuleResult:
    """Audit supported TLS versions, default cipher strength, and certificate health."""
    started = time.monotonic()
    cert_info, err = _read_cert_details(hostname, port, timeout=timeout)
    if err:
        return ModuleResult(
            module="tls_audit",
            target=f"{hostname}:{port}",
            status="error",
            summary=f"TLS connection failed on {hostname}:{port}.",
            errors=[err],
            duration_ms=int((time.monotonic() - started) * 1000),
        )

    supported_versions: dict[str, str | None] = {}
    for label, ver in _PROTOCOL_CANDIDATES:
        ok, cipher_name = _probe_tls_version(hostname, port, ver, timeout=timeout)
        if ok:
            supported_versions[label] = cipher_name

    findings: list[Finding] = [
        Finding(
            category="tls",
            title="Negotiated TLS & Cipher",
            value={
                "version": cert_info.get("default_version"),
                "cipher": cert_info.get("default_cipher"),
                "bits": cert_info.get("cipher_bits"),
            },
        ),
        Finding(
            category="tls",
            title="Supported TLS Versions",
            value=list(supported_versions.keys()),
        ),
    ]

    deprecated = [v for v in ("TLSv1.0", "TLSv1.1") if v in supported_versions]
    if deprecated:
        findings.append(
            Finding(
                category="tls",
                title="Deprecated TLS Versions Enabled",
                value=deprecated,
                severity="high",
                details="Disable TLS 1.0 and TLS 1.1; enforce TLS 1.2+ / TLS 1.3.",
            )
        )

    if "TLSv1.3" not in supported_versions:
        findings.append(
            Finding(
                category="tls",
                title="TLS 1.3 Not Observed",
                value=list(supported_versions.keys()),
                severity="low",
                details="Consider enabling TLS 1.3 for modern forward secrecy and faster handshakes.",
            )
        )

    bits = cert_info.get("cipher_bits")
    if isinstance(bits, int) and bits < 128:
        findings.append(
            Finding(
                category="tls",
                title="Weak Cipher Key Length",
                value=bits,
                severity="high",
                details="Cipher bit length is below 128 bits.",
            )
        )

    days = cert_info.get("days_remaining")
    cert_sev = "info"
    cert_details = f"Issuer: {cert_info.get('issuer_org') or cert_info.get('issuer_cn') or 'Unknown'}"
    if isinstance(days, int):
        if days < 0:
            cert_sev = "high"
            cert_details += f" (EXPIRED {-days} day(s) ago)"
        elif days < 14:
            cert_sev = "medium"
            cert_details += f" (expires in {days} day(s))"

    findings.append(
        Finding(
            category="tls-cert",
            title="Certificate Validity",
            value={
                "subject": cert_info.get("subject_cn"),
                "not_after": cert_info.get("not_after"),
                "days_remaining": days,
                "san_count": len(cert_info.get("sans", [])),
            },
            severity=cert_sev,
            details=cert_details,
        )
    )

    duration_ms = int((time.monotonic() - started) * 1000)
    return ModuleResult(
        module="tls_audit",
        target=f"{hostname}:{port}",
        status="ok",
        summary=(
            f"Default {cert_info.get('default_version')} ({cert_info.get('default_cipher')}); "
            f"supported: {', '.join(supported_versions) or 'unknown'}."
        ),
        data={
            "certificate": cert_info,
            "supported_versions": supported_versions,
            "deprecated_versions": deprecated,
        },
        findings=findings,
        duration_ms=duration_ms,
    )
