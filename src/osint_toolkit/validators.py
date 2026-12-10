"""Input validation and normalization helpers for OSINT targets."""

from __future__ import annotations

import ipaddress
import re
from urllib.parse import urlparse

_DOMAIN_RE = re.compile(
    r"^(?=.{1,253}$)(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,63}$"
)
_EMAIL_RE = re.compile(r"^[a-zA-Z0-9.!#$%&'*+/=?^_`{|}~-]+@([a-zA-Z0-9.-]+\.[a-zA-Z]{2,63})$")


def normalize_domain(raw: str) -> str:
    """Extract and validate a clean lowercase domain name from raw input or URL."""
    candidate = raw.strip().lower()
    if "://" in candidate:
        parsed = urlparse(candidate)
        candidate = parsed.hostname or ""
    else:
        candidate = candidate.split("/")[0].split(":")[0]
    candidate = candidate.rstrip(".")
    if not _DOMAIN_RE.match(candidate):
        raise ValueError(f"Invalid domain name: {raw!r}")
    return candidate


def validate_ip(raw: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address:
    """Validate and parse an IPv4 or IPv6 address."""
    try:
        return ipaddress.ip_address(raw.strip())
    except ValueError as exc:
        raise ValueError(f"Invalid IP address: {raw!r}") from exc


def validate_email(raw: str) -> tuple[str, str]:
    """Validate an email address and return (normalized_email, domain)."""
    cleaned = raw.strip().lower()
    match = _EMAIL_RE.match(cleaned)
    if not match:
        raise ValueError(f"Invalid email address: {raw!r}")
    domain = normalize_domain(match.group(1))
    return cleaned, domain


def normalize_url(raw: str) -> str:
    """Normalize a domain or URL into an HTTPS/HTTP URL."""
    cleaned = raw.strip()
    if not cleaned:
        raise ValueError("Empty URL target")
    if "://" not in cleaned:
        cleaned = f"https://{cleaned}"
    parsed = urlparse(cleaned)
    if parsed.scheme not in {"http", "https"} or not parsed.netloc:
        raise ValueError(f"Invalid HTTP/HTTPS URL: {raw!r}")
    return cleaned
