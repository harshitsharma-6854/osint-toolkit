"""Offline Indicator of Compromise (IOC) & artifact metadata extractor."""

from __future__ import annotations

import hashlib
import ipaddress
import re
import time
from pathlib import Path
from typing import Any

from osint_toolkit.models import Finding, ModuleResult

_URL_RE = re.compile(r"https?://[^\s<>\"'`\])]+", re.IGNORECASE)
_EMAIL_RE = re.compile(r"\b[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,63}\b")
_IPV4_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
_MD5_RE = re.compile(r"\b[a-fA-F0-9]{32}\b")
_SHA1_RE = re.compile(r"\b[a-fA-F0-9]{40}\b")
_SHA256_RE = re.compile(r"\b[a-fA-F0-9]{64}\b")


def extract_iocs_from_text(text: str) -> dict[str, list[str]]:
    """Extract deduplicated IOCs (URLs, emails, valid IPv4s, and hashes) from text."""
    urls = sorted({u.rstrip(".,;:)") for u in _URL_RE.findall(text)})
    emails = sorted({e.lower() for e in _EMAIL_RE.findall(text)})

    ips: set[str] = set()
    for candidate in _IPV4_RE.findall(text):
        try:
            ipaddress.IPv4Address(candidate)
            ips.add(candidate)
        except ValueError:
            continue

    sha256s = sorted({h.lower() for h in _SHA256_RE.findall(text)})
    sha1s = sorted({h.lower() for h in _SHA1_RE.findall(text)})
    md5s = sorted({h.lower() for h in _MD5_RE.findall(text)})

    return {
        "urls": urls,
        "emails": emails,
        "ipv4": sorted(ips),
        "md5": md5s,
        "sha1": sha1s,
        "sha256": sha256s,
    }


def _file_hashes(raw: bytes) -> dict[str, str]:
    return {
        "size_bytes": str(len(raw)),
        "md5": hashlib.md5(raw).hexdigest(),
        "sha256": hashlib.sha256(raw).hexdigest(),
    }


def run(file_path: str) -> ModuleResult:
    """Inspect a local file offline for cryptographic hashes and embedded IOCs."""
    started = time.monotonic()
    path = Path(file_path).expanduser()

    if not path.is_file():
        return ModuleResult(
            module="ioc_extractor",
            target=str(path),
            status="error",
            summary=f"File not found: {path}",
            errors=[f"No such file: {path}"],
            duration_ms=int((time.monotonic() - started) * 1000),
        )

    raw = path.read_bytes()
    hashes = _file_hashes(raw)
    text = raw.decode("utf-8", errors="replace")
    iocs = extract_iocs_from_text(text)

    findings: list[Finding] = [
        Finding(category="file", title="File Hashes", value=hashes)
    ]
    total_iocs = 0
    for kind, items in iocs.items():
        if items:
            total_iocs += len(items)
            findings.append(
                Finding(
                    category="ioc",
                    title=f"Extracted {kind.upper()}",
                    value=items,
                    details=f"{len(items)} unique {kind} indicator(s) found.",
                )
            )

    data: dict[str, Any] = {
        "path": str(path.resolve()),
        "hashes": hashes,
        "iocs": iocs,
    }
    return ModuleResult(
        module="ioc_extractor",
        target=str(path),
        status="ok",
        summary=f"Extracted {total_iocs} unique IOC(s) from {path.name} ({len(raw)} bytes).",
        data=data,
        findings=findings,
        duration_ms=int((time.monotonic() - started) * 1000),
    )
