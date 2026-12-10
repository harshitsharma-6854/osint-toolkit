"""Rate-limited TCP port and service banner auditor for authorized targets."""

from __future__ import annotations

import ipaddress
import socket
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import Any

from osint_toolkit.models import Finding, ModuleResult

DEFAULT_PORTS = (
    21, 22, 25, 53, 80, 110, 143, 443, 445, 587,
    993, 995, 3306, 3389, 5432, 6379, 8000, 8080, 8443,
)

COMMON_SERVICES = {
    21: "ftp",
    22: "ssh",
    25: "smtp",
    53: "dns",
    80: "http",
    110: "pop3",
    143: "imap",
    443: "https",
    445: "smb",
    587: "submission",
    993: "imaps",
    995: "pop3s",
    3306: "mysql",
    3389: "rdp",
    5432: "postgresql",
    6379: "redis",
    8000: "http-alt",
    8080: "http-proxy",
    8443: "https-alt",
}

SENSITIVE_UNENCRYPTED_PORTS = {21, 23, 25, 110, 143, 445, 3306, 6379}
MAX_PORTS_PER_RUN = 1024


def parse_ports(spec: str | None) -> list[int]:
    """Parse comma-separated ports and ranges (e.g. '22,80,8000-8010')."""
    if not spec or not spec.strip():
        return list(DEFAULT_PORTS)

    ports: set[int] = set()
    for part in spec.split(","):
        token = part.strip()
        if not token:
            continue
        if "-" in token:
            bounds = token.split("-", 1)
            try:
                start = int(bounds[0])
                end = int(bounds[1])
            except ValueError as exc:
                raise ValueError(f"Invalid port range: {token!r}") from exc
            if start < 1 or end > 65535 or start > end:
                raise ValueError(f"Port range out of bounds (1-65535): {token!r}")
            if (end - start + 1) + len(ports) > MAX_PORTS_PER_RUN:
                raise ValueError(f"Port count exceeds safety cap of {MAX_PORTS_PER_RUN} ports.")
            ports.update(range(start, end + 1))
        else:
            try:
                port = int(token)
            except ValueError as exc:
                raise ValueError(f"Invalid port number: {token!r}") from exc
            if port < 1 or port > 65535:
                raise ValueError(f"Port out of bounds (1-65535): {port}")
            ports.add(port)
            if len(ports) > MAX_PORTS_PER_RUN:
                raise ValueError(f"Port count exceeds safety cap of {MAX_PORTS_PER_RUN} ports.")

    if not ports:
        raise ValueError("No valid ports specified.")
    return sorted(ports)


def is_loopback_target(host: str) -> bool:
    """Return True if target resolves exclusively to loopback (safe local lab)."""
    if host.lower() == "localhost":
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def _probe_port(
    host: str,
    port: int,
    *,
    timeout: float,
    grab_banner: bool,
    delay: float,
) -> dict[str, Any] | None:
    if delay > 0:
        time.sleep(delay)

    try:
        with socket.create_connection((host, port), timeout=timeout) as sock:
            sock.settimeout(min(timeout, 1.5))
            banner = ""
            if grab_banner:
                try:
                    raw = sock.recv(256)
                    if not raw and port in (80, 8000, 8080):
                        sock.sendall(f"HEAD / HTTP/1.0\r\nHost: {host}\r\n\r\n".encode("ascii", errors="ignore"))
                        raw = sock.recv(256)
                    banner = raw.decode("utf-8", errors="replace").strip().splitlines()[0][:120] if raw else ""
                except OSError:
                    banner = ""

            service = COMMON_SERVICES.get(port)
            if not service:
                try:
                    service = socket.getservbyport(port, "tcp")
                except OSError:
                    service = "unknown"

            return {
                "port": port,
                "service": service,
                "banner": banner,
            }
    except OSError:
        return None


def run(
    host: str,
    *,
    ports_spec: str | None = None,
    timeout: float = 1.5,
    max_workers: int = 16,
    delay: float = 0.02,
    grab_banner: bool = True,
) -> ModuleResult:
    """Run a bounded TCP connect & banner check on specified ports."""
    started = time.monotonic()
    ports = parse_ports(ports_spec)

    try:
        resolved_ip = socket.gethostbyname(host)
    except OSError as exc:
        return ModuleResult(
            module="port_audit",
            target=host,
            status="error",
            summary=f"Could not resolve host {host}.",
            errors=[str(exc)],
            duration_ms=int((time.monotonic() - started) * 1000),
        )

    open_ports: list[dict[str, Any]] = []
    workers = max(1, min(max_workers, len(ports), 32))
    with ThreadPoolExecutor(max_workers=workers) as pool:
        futures = [
            pool.submit(
                _probe_port,
                resolved_ip,
                p,
                timeout=timeout,
                grab_banner=grab_banner,
                delay=delay,
            )
            for p in ports
        ]
        for fut in as_completed(futures):
            res = fut.result()
            if res is not None:
                open_ports.append(res)

    open_ports.sort(key=lambda item: item["port"])
    findings: list[Finding] = []

    if open_ports:
        findings.append(
            Finding(
                category="ports",
                title="Open TCP Ports",
                value=[f"{p['port']}/{p['service']}" for p in open_ports],
                severity="info",
                details=f"Checked {len(ports)} port(s) on {resolved_ip}; {len(open_ports)} open.",
            )
        )
        for p in open_ports:
            if p["banner"]:
                findings.append(
                    Finding(
                        category="banner",
                        title=f"Port {p['port']} ({p['service']}) Banner",
                        value=p["banner"],
                        severity="info",
                    )
                )
            if p["port"] in SENSITIVE_UNENCRYPTED_PORTS:
                findings.append(
                    Finding(
                        category="exposure",
                        title=f"Sensitive/Unencrypted Service Exposed ({p['port']}/{p['service']})",
                        value=p["port"],
                        severity="medium",
                        details="Verify this port is intentionally exposed and protected with TLS/firewall rules.",
                    )
                )
    else:
        findings.append(
            Finding(
                category="ports",
                title="Open TCP Ports",
                value=[],
                severity="info",
                details=f"No open ports detected among {len(ports)} checked port(s).",
            )
        )

    duration_ms = int((time.monotonic() - started) * 1000)
    return ModuleResult(
        module="port_audit",
        target=host,
        status="ok",
        summary=f"Found {len(open_ports)} open TCP port(s) out of {len(ports)} checked on {resolved_ip}.",
        data={
            "host": host,
            "resolved_ip": resolved_ip,
            "checked_count": len(ports),
            "open_ports": open_ports,
        },
        findings=findings,
        duration_ms=duration_ms,
    )
