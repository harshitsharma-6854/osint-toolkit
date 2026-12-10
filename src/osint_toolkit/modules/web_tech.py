"""Lightweight web metadata, TLS certificate, and security header inspection."""

from __future__ import annotations

import re
import socket
import ssl
import time
from datetime import datetime, timezone
from typing import Any
from urllib.parse import urlparse

from osint_toolkit.http_client import fetch_url
from osint_toolkit.models import Finding, ModuleResult

SECURITY_HEADERS = (
    "strict-transport-security",
    "content-security-policy",
    "x-frame-options",
    "x-content-type-options",
    "referrer-policy",
    "permissions-policy",
)

_TITLE_RE = re.compile(r"<title[^>]*>(.*?)</title>", re.IGNORECASE | re.DOTALL)
_META_GEN_RE = re.compile(
    r'<meta[^>]+name=["\']generator["\'][^>]+content=["\']([^"\']+)["\']',
    re.IGNORECASE,
)


def inspect_tls(hostname: str, port: int = 443, timeout: float = 8.0) -> tuple[dict[str, Any], str | None]:
    """Retrieve TLS certificate and cipher metadata for a host."""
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
        "tls_version": version,
        "cipher": cipher[0] if cipher else None,
        "subject_cn": subject.get("commonName"),
        "issuer_cn": issuer.get("commonName"),
        "issuer_org": issuer.get("organizationName"),
        "not_before": cert.get("notBefore"),
        "not_after": not_after_raw,
        "days_remaining": days_remaining,
        "san_count": len(sans),
        "sans": sans[:50],
    }, None


def detect_technologies(headers: dict[str, str], html: str) -> list[str]:
    """Identify lightweight passive technology hints from headers and HTML."""
    hints: set[str] = set()
    server = headers.get("server", "")
    powered_by = headers.get("x-powered-by", "")
    if server:
        hints.add(f"Server: {server}")
    if powered_by:
        hints.add(f"Powered-By: {powered_by}")

    header_str = " ".join(headers.keys())
    if "cf-ray" in headers or "cloudflare" in server.lower():
        hints.add("CDN/WAF: Cloudflare")
    if "x-amz-cf-id" in headers:
        hints.add("CDN: AWS CloudFront")
    if "x-vercel-id" in headers:
        hints.add("Hosting: Vercel")
    if "x-github-request-id" in headers:
        hints.add("Hosting: GitHub Pages")
    if "x-served-by" in headers and "cache-" in headers.get("x-served-by", "").lower():
        hints.add("CDN: Fastly")
    if "x-drupal" in header_str:
        hints.add("CMS: Drupal")

    gen_match = _META_GEN_RE.search(html)
    if gen_match:
        hints.add(f"Generator: {gen_match.group(1).strip()}")

    lower_html = html.lower()
    if "wp-content/" in lower_html or "wp-includes/" in lower_html:
        hints.add("CMS: WordPress")
    if "__next_data__" in lower_html or "/_next/static/" in lower_html:
        hints.add("Framework: Next.js")
    if "data-reactroot" in lower_html or "react" in lower_html and "_react" in lower_html:
        hints.add("Library: React")

    return sorted(hints)


def run(target_url: str, *, timeout: float = 10.0) -> ModuleResult:
    """Inspect HTTP headers, TLS certificate, tech hints, and security.txt/robots.txt."""
    started = time.monotonic()
    parsed = urlparse(target_url)
    hostname = parsed.hostname or ""
    base_origin = f"{parsed.scheme}://{parsed.netloc}"

    findings: list[Finding] = []
    errors: list[str] = []

    tls_info: dict[str, Any] = {}
    if parsed.scheme == "https" and hostname:
        tls_info, tls_err = inspect_tls(hostname, parsed.port or 443, timeout=timeout)
        if tls_err:
            errors.append(f"TLS: {tls_err}")
        else:
            days = tls_info.get("days_remaining")
            sev = "info"
            details = f"Issuer: {tls_info.get('issuer_org') or tls_info.get('issuer_cn') or 'Unknown'}"
            if isinstance(days, int) and days < 14:
                sev = "high" if days < 0 else "medium"
                details += f" (expires in {days} day(s))"
            findings.append(
                Finding(
                    category="tls",
                    title="TLS Certificate",
                    value={
                        "subject": tls_info.get("subject_cn"),
                        "issuer": tls_info.get("issuer_cn"),
                        "not_after": tls_info.get("not_after"),
                        "days_remaining": days,
                        "tls_version": tls_info.get("tls_version"),
                    },
                    severity=sev,
                    details=details,
                )
            )

    resp = fetch_url(target_url, timeout=timeout)
    if resp.error and resp.status == 0:
        errors.append(f"HTTP: {resp.error}")
        return ModuleResult(
            module="web_tech",
            target=target_url,
            status="error",
            summary="Failed to fetch target URL.",
            data={"tls": tls_info},
            findings=findings,
            errors=errors,
            duration_ms=int((time.monotonic() - started) * 1000),
        )

    html = resp.text()
    title_match = _TITLE_RE.search(html)
    page_title = " ".join(title_match.group(1).split()) if title_match else None

    present_sec = {h: resp.headers[h] for h in SECURITY_HEADERS if h in resp.headers}
    missing_sec = [h for h in SECURITY_HEADERS if h not in resp.headers]
    tech_hints = detect_technologies(resp.headers, html)

    findings.append(
        Finding(
            category="http",
            title="HTTP Response",
            value={"final_url": resp.url, "status": resp.status, "title": page_title},
        )
    )
    findings.append(
        Finding(
            category="http-security",
            title="Security Headers Present",
            value=list(present_sec.keys()),
            severity="info",
            details=f"{len(present_sec)}/{len(SECURITY_HEADERS)} recommended security headers present.",
        )
    )
    if missing_sec:
        findings.append(
            Finding(
                category="http-security",
                title="Missing Security Headers",
                value=missing_sec,
                severity="low",
                details="Consider configuring missing defensive HTTP headers.",
            )
        )
    if tech_hints:
        findings.append(
            Finding(
                category="fingerprint",
                title="Passive Technology Hints",
                value=tech_hints,
            )
        )

    # Check passive well-known metadata files
    robots_resp = fetch_url(f"{base_origin}/robots.txt", timeout=timeout, max_bytes=100_000)
    has_robots = robots_resp.status == 200 and bool(robots_resp.body.strip())

    sec_txt_resp = fetch_url(
        f"{base_origin}/.well-known/security.txt", timeout=timeout, max_bytes=100_000
    )
    has_security_txt = sec_txt_resp.status == 200 and "contact:" in sec_txt_resp.text().lower()

    findings.append(
        Finding(
            category="http",
            title="Standard Metadata Files",
            value={"robots.txt": has_robots, "security.txt": has_security_txt},
        )
    )

    duration_ms = int((time.monotonic() - started) * 1000)
    return ModuleResult(
        module="web_tech",
        target=target_url,
        status="partial" if errors else "ok",
        summary=f"HTTP {resp.status}; {len(present_sec)}/{len(SECURITY_HEADERS)} security headers; {len(tech_hints)} tech hint(s).",
        data={
            "final_url": resp.url,
            "status": resp.status,
            "title": page_title,
            "tls": tls_info,
            "security_headers_present": present_sec,
            "security_headers_missing": missing_sec,
            "technologies": tech_hints,
            "robots_txt": has_robots,
            "security_txt": has_security_txt,
        },
        findings=findings,
        errors=errors,
        duration_ms=duration_ms,
    )
