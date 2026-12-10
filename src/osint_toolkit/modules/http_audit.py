"""CORS, cookie security flag, and defensive HTTP header auditor."""

from __future__ import annotations

import ssl
import time
import urllib.error
import urllib.request
from typing import Any

from osint_toolkit.http_client import USER_AGENT
from osint_toolkit.models import Finding, ModuleResult
from osint_toolkit.modules.web_tech import SECURITY_HEADERS

_TEST_UNTRUSTED_ORIGIN = "https://untrusted-audit.example"


def _send_raw_request(
    url: str,
    *,
    method: str = "GET",
    headers: dict[str, str] | None = None,
    timeout: float = 10.0,
) -> tuple[int, list[tuple[str, str]], str | None]:
    """Send an HTTP request preserving duplicate headers (like multiple Set-Cookie)."""
    req_headers = {"User-Agent": USER_AGENT}
    if headers:
        req_headers.update(headers)
    req = urllib.request.Request(url, headers=req_headers, method=method)
    ctx = ssl.create_default_context()

    try:
        with urllib.request.urlopen(req, timeout=timeout, context=ctx) as resp:
            return getattr(resp, "status", 200), list(resp.headers.items()), None
    except urllib.error.HTTPError as exc:
        hdrs = list(exc.headers.items()) if exc.headers else []
        return exc.code, hdrs, None
    except Exception as exc:
        return 0, [], str(exc)


def analyze_cookies(set_cookie_values: list[str]) -> list[dict[str, Any]]:
    """Inspect Set-Cookie headers for missing Secure, HttpOnly, or SameSite flags."""
    issues: list[dict[str, Any]] = []
    for raw in set_cookie_values:
        parts = [p.strip() for p in raw.split(";") if p.strip()]
        if not parts:
            continue
        name = parts[0].split("=", 1)[0].strip()
        attrs = {p.lower().split("=", 1)[0].strip() for p in parts[1:]}
        missing: list[str] = []
        if "secure" not in attrs:
            missing.append("Secure")
        if "httponly" not in attrs:
            missing.append("HttpOnly")
        if "samesite" not in attrs:
            missing.append("SameSite")
        issues.append({"cookie": name, "missing_flags": missing})
    return issues


def run(target_url: str, *, timeout: float = 10.0) -> ModuleResult:
    """Audit CORS reflection, Set-Cookie flags, and HTTP security/disclosure headers."""
    started = time.monotonic()
    status, raw_headers, err = _send_raw_request(
        target_url,
        method="GET",
        headers={"Origin": _TEST_UNTRUSTED_ORIGIN},
        timeout=timeout,
    )
    if err or status == 0:
        return ModuleResult(
            module="http_audit",
            target=target_url,
            status="error",
            summary="HTTP audit request failed.",
            errors=[err or "No response"],
            duration_ms=int((time.monotonic() - started) * 1000),
        )

    header_map = {k.lower(): v for k, v in raw_headers}
    set_cookies = [v for k, v in raw_headers if k.lower() == "set-cookie"]

    findings: list[Finding] = []

    # 1. CORS reflection check
    acao = header_map.get("access-control-allow-origin", "")
    acac = header_map.get("access-control-allow-credentials", "").lower()
    cors_status = "none"
    if acao == _TEST_UNTRUSTED_ORIGIN and acac == "true":
        cors_status = "reflected-with-credentials"
        findings.append(
            Finding(
                category="cors",
                title="Permissive CORS Origin Reflection with Credentials",
                value={"ACAO": acao, "ACAC": acac},
                severity="high",
                details="Server reflected an untrusted Origin while allowing credentials.",
            )
        )
    elif acao == _TEST_UNTRUSTED_ORIGIN:
        cors_status = "reflected"
        findings.append(
            Finding(
                category="cors",
                title="CORS Arbitrary Origin Reflection",
                value={"ACAO": acao},
                severity="medium",
                details="Server reflected an arbitrary Origin header in Access-Control-Allow-Origin.",
            )
        )
    elif acao == "*" and acac == "true":
        cors_status = "wildcard-with-credentials"
        findings.append(
            Finding(
                category="cors",
                title="Wildcard CORS with Credentials",
                value={"ACAO": acao, "ACAC": acac},
                severity="medium",
            )
        )
    elif acao:
        cors_status = acao
        findings.append(
            Finding(
                category="cors",
                title="CORS Policy",
                value={"ACAO": acao, "ACAC": acac or "unset"},
                severity="info",
            )
        )

    # 2. Cookie flags audit
    cookie_results = analyze_cookies(set_cookies)
    for item in cookie_results:
        if item["missing_flags"]:
            findings.append(
                Finding(
                    category="cookies",
                    title=f"Cookie Missing Flags: {item['cookie']}",
                    value=item["missing_flags"],
                    severity="medium" if "HttpOnly" in item["missing_flags"] or "Secure" in item["missing_flags"] else "low",
                    details="Add missing cookie hardening attributes.",
                )
            )
        else:
            findings.append(
                Finding(
                    category="cookies",
                    title=f"Cookie Properly Hardened: {item['cookie']}",
                    value=["Secure", "HttpOnly", "SameSite"],
                    severity="info",
                )
            )

    # 3. Security headers & server version disclosure
    missing_sec = [h for h in SECURITY_HEADERS if h not in header_map]
    present_sec = [h for h in SECURITY_HEADERS if h in header_map]
    findings.append(
        Finding(
            category="http-security",
            title="Security Headers Coverage",
            value=f"{len(present_sec)}/{len(SECURITY_HEADERS)}",
            severity="info" if not missing_sec else "low",
            details=f"Missing: {', '.join(missing_sec)}" if missing_sec else "All checked headers present.",
        )
    )

    disclosure = {
        k: header_map[k]
        for k in ("server", "x-powered-by", "x-aspnet-version")
        if k in header_map
    }
    if disclosure:
        findings.append(
            Finding(
                category="disclosure",
                title="Server Technology Headers Exposed",
                value=disclosure,
                severity="low",
                details="Consider stripping detailed version banners in production responses.",
            )
        )

    duration_ms = int((time.monotonic() - started) * 1000)
    return ModuleResult(
        module="http_audit",
        target=target_url,
        status="ok",
        summary=(
            f"HTTP {status}; CORS={cors_status}; "
            f"{len(cookie_results)} cookie(s) inspected; "
            f"{len(present_sec)}/{len(SECURITY_HEADERS)} security headers."
        ),
        data={
            "status": status,
            "cors": {"acao": acao, "acac": acac, "assessment": cors_status},
            "cookies": cookie_results,
            "security_headers_present": present_sec,
            "security_headers_missing": missing_sec,
            "disclosure_headers": disclosure,
        },
        findings=findings,
        duration_ms=duration_ms,
    )
