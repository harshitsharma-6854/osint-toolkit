"""Interactive Kali-style terminal menu for osint_toolkit."""

from __future__ import annotations

import os
import re
import socket
import sys
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from pathlib import Path
from typing import Callable

from osint_toolkit import __version__
from osint_toolkit.models import ModuleResult, ReconReport
from osint_toolkit.modules import (
    dns_recon,
    email_osint,
    http_audit,
    ioc_extractor,
    ip_asn,
    port_audit,
    rdap_whois,
    subdomain_ct,
    tls_audit,
    web_tech,
)
from osint_toolkit.reporter import render_terminal, write_outputs
from osint_toolkit.validators import (
    normalize_domain,
    normalize_url,
    validate_email,
    validate_ip,
)

BANNER = r"""
   ___  ____ ___ _   _ _____     ____  _____ ____ ___  _   _
  / _ \/ ___|_ _| \ | |_   _|   |  _ \| ____/ ___/ _ \| \ | |
 | | | \___ \| ||  \| | | |_____| |_) |  _|| |  | | | |  \| |
 | |_| |___) | || |\  | | |_____|  _ <| |__| |__| |_| | |\  |
  \___/|____/___|_| \_| |_|     |_| \_\_____\____\___/|_| \_|
"""


def _use_color() -> bool:
    if os.environ.get("NO_COLOR"):
        return False
    return sys.stdout.isatty()


def _paint(text: str, code: str, *, color: bool | None = None) -> str:
    enabled = _use_color() if color is None else color
    if not enabled:
        return text
    return f"\033[{code}m{text}\033[0m"


def _paint_banner(banner: str, *, color: bool | None = None) -> str:
    """Render ASCII banner with a modern Ultraviolet-to-Cyan vertical gradient."""
    enabled = _use_color() if color is None else color
    lines = banner.strip("\n").splitlines()
    if not enabled:
        return "\n".join(lines)
    # 256-color gradient: deep violet -> lavender -> sky blue -> electric cyan
    gradient = ("1;38;5;135", "1;38;5;141", "1;38;5;111", "1;38;5;75", "1;38;5;51")
    colored = [
        f"\033[{gradient[i % len(gradient)]}m{line}\033[0m"
        for i, line in enumerate(lines)
    ]
    return "\n".join(colored)


# Modern "Ultraviolet & Ice" 256-color palette (uncommon, clean, zero-green)
_C_ACCENT = "1;38;5;141"   # Ultraviolet (menu numbers)
_C_CYAN = "1;38;5;39"      # Electric Sky Cyan ([+], [>], [9])
_C_CORAL = "1;38;5;210"    # Soft Coral ([!] headings)
_C_ALERT = "1;38;5;203"    # Crimson Coral (errors/aborts)
_C_MUTED = "38;5;245"      # Cool Slate (secondary descriptions)


def _slugify(value: str) -> str:
    cleaned = re.sub(r"[^a-zA-Z0-9._-]+", "_", value).strip("._-")
    return cleaned or "target"


def _ask(prompt: str, default: str | None = None, *, input_fn: Callable[[str], str] = input) -> str:
    tag = _paint("[+]", _C_CYAN)
    suffix = f" [{default}]" if default is not None else ""
    raw = input_fn(f"{tag} {prompt}{suffix} : ").strip()
    if not raw and default is not None:
        return default
    return raw


def _ask_yes_no(prompt: str, default: bool = False, *, input_fn: Callable[[str], str] = input) -> bool:
    hint = "Y/n" if default else "y/N"
    ans = _ask(f"{prompt} ({hint})", "", input_fn=input_fn).lower()
    if not ans:
        return default
    return ans in {"y", "yes"}


def print_header() -> None:
    print(_paint_banner(BANNER))
    print()
    print(f"{_paint('[>]', _C_CYAN)} Tool Name : {_paint('OSINT-RECON', _C_ACCENT)}")
    print(f"{_paint(' |--->', _C_MUTED)} Suite     : Passive OSINT & Authorized Security Audit")
    print(f"{_paint(' |--->', _C_MUTED)} Tools     : 8 individual tools + All-in-One Parallel Suite")
    print(f"{_paint(' |--->', _C_MUTED)} Notice    : Authorized & educational use only")
    print(f"{_paint('[>]', _C_CYAN)} Version   : {__version__}")
    print()


def print_menu() -> None:
    print(_paint("[!] Select a Tool :", _C_CORAL))
    print()
    items = [
        ("1", "Domain Recon", "DNS, RDAP, Subdomains, Web/TLS"),
        ("2", "IP Intelligence", "Classification, PTR, RDAP Network"),
        ("3", "Email OSINT", "MX Provider, SPF/DMARC, Gravatar"),
        ("4", "Web & Tech Info", "TLS Cert, Headers, Tech Hints"),
        ("5", "TLS / Cipher Audit", "TLS 1.0-1.3, Cipher Strength, Expiry"),
        ("6", "Web Security Audit", "CORS, Cookie Flags, Header Disclosure"),
        ("7", "Port & Banner Audit", "Rate-limited TCP Check (Authorized)"),
        ("8", "Offline IOC Extract", "Hashes, URLs, IPs, Emails from File"),
        ("9", "Run ALL Tools", "Execute full parallel suite on target"),
        ("0", "Exit", "Quit interactive session"),
    ]
    for num, name, desc in items:
        idx = _paint(f"[{num}]", _C_CYAN if num == "9" else (_C_MUTED if num == "0" else _C_ACCENT))
        label = _paint(f"{name:<20}", _C_CYAN if num == "9" else "1;37")
        print(f" {idx} {label} {_paint(f'({desc})', _C_MUTED)}")
    print()


def _maybe_save_report(
    report: ReconReport,
    *,
    input_fn: Callable[[str], str] = input,
) -> None:
    choice = _ask("Save report? (none/md/html/json/all)", "none", input_fn=input_fn).lower()
    if choice in {"", "none", "n", "no"}:
        return

    stamp = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
    base = Path("reports") / f"{_slugify(report.target)}_{report.target_type}_{stamp}"

    json_path = f"{base}.json" if choice in {"json", "all"} else None
    md_path = f"{base}.md" if choice in {"md", "all"} else None
    html_path = f"{base}.html" if choice in {"html", "all"} else None

    if not any([json_path, md_path, html_path]):
        print(_paint(f"[!] Unknown export option {choice!r}; skipping file export.", _C_CORAL))
        return

    written = write_outputs(report, json_path=json_path, md_path=md_path, html_path=html_path)
    for path in written:
        print(f"{_paint('[+]', _C_CYAN)} Saved : {path}")


def run_all_tools_on_target(
    target: str,
    *,
    resolve_subdomains: bool = False,
    include_ports: bool = False,
    ports_spec: str | None = None,
    email_target: str | None = None,
    ioc_file: str | None = None,
    timeout: float = 10.0,
) -> ReconReport:
    """Execute all applicable OSINT and audit modules concurrently against a target."""
    raw = target.strip()
    is_ip = False
    is_localhost = raw.lower() == "localhost"
    target_url: str | None = None
    domain: str | None = None
    ip_str: str | None = None

    try:
        ip_obj = validate_ip(raw)
        ip_str = str(ip_obj)
        is_ip = True
    except ValueError:
        if is_localhost:
            ip_str = "127.0.0.1"
            target_url = "http://localhost"
        elif "://" in raw:
            target_url = normalize_url(raw)
            domain = normalize_domain(raw)
        else:
            domain = normalize_domain(raw)
            target_url = f"https://{domain}"

    if domain and not ip_str:
        try:
            ip_str = socket.gethostbyname(domain)
        except OSError:
            ip_str = None

    futures: list[tuple[str, object]] = []
    with ThreadPoolExecutor(max_workers=8) as pool:
        if domain:
            futures.append(("dns", pool.submit(dns_recon.run, domain, timeout=timeout)))
            futures.append(("rdap", pool.submit(rdap_whois.run_domain, domain, timeout=timeout)))
            futures.append(
                (
                    "ct",
                    pool.submit(
                        subdomain_ct.run,
                        domain,
                        resolve=resolve_subdomains,
                        timeout=max(timeout, 15.0),
                    ),
                )
            )
            futures.append(("tls", pool.submit(tls_audit.run, domain, timeout=timeout)))
        if target_url:
            futures.append(("web", pool.submit(web_tech.run, target_url, timeout=timeout)))
            futures.append(("web_audit", pool.submit(http_audit.run, target_url, timeout=timeout)))
        if ip_str:
            futures.append(("ip", pool.submit(ip_asn.run, ip_str, timeout=timeout)))
        if include_ports:
            host_for_ports = ip_str or domain or raw
            futures.append(
                (
                    "ports",
                    pool.submit(
                        port_audit.run,
                        host_for_ports,
                        ports_spec=ports_spec,
                        timeout=min(timeout, 3.0),
                    ),
                )
            )
        if email_target:
            cleaned_email, _ = validate_email(email_target)
            futures.append(
                ("email", pool.submit(email_osint.run, cleaned_email, timeout=timeout))
            )
        if ioc_file:
            futures.append(("ioc", pool.submit(ioc_extractor.run, ioc_file)))

        results: list[ModuleResult] = [fut.result() for _label, fut in futures]

    report_target = domain or ip_str or raw
    report_type = "all-ip" if is_ip else "all"
    return ReconReport(target=report_target, target_type=report_type, results=results)


def _run_domain_flow(input_fn: Callable[[str], str]) -> ReconReport:
    raw = _ask("Enter Target Domain (e.g. python.org)", input_fn=input_fn)
    domain = normalize_domain(raw)
    resolve = _ask_yes_no("Resolve discovered subdomains via DNS?", default=False, input_fn=input_fn)

    print(f"{_paint('[+]', _C_CYAN)} Running DNS, RDAP, CT Subdomains, and Web/TLS checks on {domain}...")
    with ThreadPoolExecutor(max_workers=4) as pool:
        f_dns = pool.submit(dns_recon.run, domain)
        f_rdap = pool.submit(rdap_whois.run_domain, domain)
        f_ct = pool.submit(subdomain_ct.run, domain, resolve=resolve)
        f_web = pool.submit(web_tech.run, f"https://{domain}")
        results: list[ModuleResult] = [
            f_dns.result(),
            f_rdap.result(),
            f_ct.result(),
            f_web.result(),
        ]
    return ReconReport(target=domain, target_type="domain", results=results)


def _run_ip_flow(input_fn: Callable[[str], str]) -> ReconReport:
    raw = _ask("Enter IPv4/IPv6 Address (e.g. 8.8.8.8)", input_fn=input_fn)
    ip_obj = validate_ip(raw)
    print(f"{_paint('[+]', _C_CYAN)} Inspecting IP {ip_obj}...")
    return ReconReport(target=str(ip_obj), target_type="ip", results=[ip_asn.run(str(ip_obj))])


def _run_email_flow(input_fn: Callable[[str], str]) -> ReconReport:
    raw = _ask("Enter Email Address (e.g. security@example.com)", input_fn=input_fn)
    email, _ = validate_email(raw)
    grav = _ask_yes_no("Check public Gravatar profile?", default=True, input_fn=input_fn)
    print(f"{_paint('[+]', _C_CYAN)} Checking mail provider and SPF/DMARC posture for {email}...")
    return ReconReport(
        target=email,
        target_type="email",
        results=[email_osint.run(email, check_gravatar=grav)],
    )


def _run_web_flow(input_fn: Callable[[str], str]) -> ReconReport:
    raw = _ask("Enter Domain or URL (e.g. https://example.com)", input_fn=input_fn)
    url = normalize_url(raw)
    print(f"{_paint('[+]', _C_CYAN)} Inspecting {url}...")
    return ReconReport(target=url, target_type="web", results=[web_tech.run(url)])


def _run_tls_flow(input_fn: Callable[[str], str]) -> ReconReport:
    raw = _ask("Enter Hostname (e.g. python.org)", input_fn=input_fn)
    host = "localhost" if raw.strip().lower() == "localhost" else normalize_domain(raw)
    port_raw = _ask("TLS Port", "443", input_fn=input_fn)
    port = int(port_raw)
    if port < 1 or port > 65535:
        raise ValueError(f"Port out of range (1-65535): {port}")
    print(f"{_paint('[+]', _C_CYAN)} Auditing TLS versions and ciphers on {host}:{port}...")
    return ReconReport(
        target=f"{host}:{port}",
        target_type="tls",
        results=[tls_audit.run(host, port=port)],
    )


def _run_web_audit_flow(input_fn: Callable[[str], str]) -> ReconReport:
    raw = _ask("Enter Target URL (e.g. https://example.com)", input_fn=input_fn)
    url = normalize_url(raw)
    print(f"{_paint('[+]', _C_CYAN)} Auditing CORS, cookies, and security headers on {url}...")
    return ReconReport(target=url, target_type="web-audit", results=[http_audit.run(url)])


def _run_ports_flow(input_fn: Callable[[str], str]) -> ReconReport | None:
    raw = _ask("Enter Hostname or IP (e.g. 127.0.0.1)", input_fn=input_fn).strip()
    try:
        target_host = str(validate_ip(raw))
    except ValueError:
        target_host = "localhost" if raw.lower() == "localhost" else normalize_domain(raw)

    if not port_audit.is_loopback_target(target_host):
        ok = _ask_yes_no(
            f"Confirm you own or have explicit permission to audit {target_host}?",
            default=False,
            input_fn=input_fn,
        )
        if not ok:
            print(_paint("[!] Aborted: authorization confirmation is required for remote hosts.", _C_ALERT))
            return None

    ports_spec = _ask("Ports or range (leave empty for 19 common ports)", "", input_fn=input_fn)
    grab = _ask_yes_no("Grab service banners on open ports?", default=True, input_fn=input_fn)
    print(f"{_paint('[+]', _C_CYAN)} Checking TCP ports on {target_host}...")
    res = port_audit.run(target_host, ports_spec=ports_spec or None, grab_banner=grab)
    return ReconReport(target=target_host, target_type="ports", results=[res])


def _run_ioc_flow(input_fn: Callable[[str], str]) -> ReconReport:
    path = _ask("Enter Local File Path (e.g. report.md)", input_fn=input_fn)
    print(f"{_paint('[+]', _C_CYAN)} Extracting hashes and IOCs offline from {path}...")
    return ReconReport(target=path, target_type="file", results=[ioc_extractor.run(path)])


def _run_all_flow(input_fn: Callable[[str], str]) -> ReconReport:
    target = _ask("Enter Target Domain, URL, or IP (e.g. python.org)", input_fn=input_fn)
    resolve = False
    if "://" in target or not _looks_like_ip_or_localhost(target):
        resolve = _ask_yes_no("Resolve discovered subdomains via DNS?", default=False, input_fn=input_fn)

    include_ports = False
    if port_audit.is_loopback_target(target.strip()):
        include_ports = _ask_yes_no("Include local TCP port audit?", default=True, input_fn=input_fn)
    else:
        include_ports = _ask_yes_no(
            f"Include TCP port audit? (Confirm you own/have permission for {target.strip()})",
            default=False,
            input_fn=input_fn,
        )

    email_target = _ask("Optional Email to check (press Enter to skip)", "", input_fn=input_fn)
    ioc_file = _ask("Optional Local File for IOC extraction (press Enter to skip)", "", input_fn=input_fn)

    print(f"{_paint('[+]', _C_CYAN)} Running ALL selected tools simultaneously on {target.strip()}...")
    return run_all_tools_on_target(
        target,
        resolve_subdomains=resolve,
        include_ports=include_ports,
        email_target=email_target or None,
        ioc_file=ioc_file or None,
    )


def _looks_like_ip_or_localhost(raw: str) -> bool:
    if raw.strip().lower() == "localhost":
        return True
    try:
        validate_ip(raw)
        return True
    except ValueError:
        return False


def run_interactive(*, input_fn: Callable[[str], str] = input) -> int:
    """Launch the guided interactive terminal menu loop."""
    handlers: dict[str, Callable[[Callable[[str], str]], ReconReport | None]] = {
        "1": _run_domain_flow,
        "2": _run_ip_flow,
        "3": _run_email_flow,
        "4": _run_web_flow,
        "5": _run_tls_flow,
        "6": _run_web_audit_flow,
        "7": _run_ports_flow,
        "8": _run_ioc_flow,
        "9": _run_all_flow,
    }

    try:
        print_header()
        while True:
            print_menu()
            choice = input_fn(f"{_paint('[>]', _C_CYAN)} ").strip()
            if choice in {"0", "q", "quit", "exit"}:
                print(f"{_paint('[+]', _C_CYAN)} Exiting osint-recon.")
                return 0

            handler = handlers.get(choice)
            if not handler:
                print(_paint("[!] Invalid option. Choose 1-9 or 0 to exit.", _C_ALERT))
                print()
                continue

            print()
            try:
                report = handler(input_fn)
                if report is not None:
                    print()
                    print(render_terminal(report), end="")
                    _maybe_save_report(report, input_fn=input_fn)
            except ValueError as exc:
                print(_paint(f"[!] Input error: {exc}", _C_ALERT))
            except Exception as exc:
                print(_paint(f"[!] Unexpected error: {exc}", _C_ALERT))

            print()
            cont = input_fn(f"{_paint('[+]', _C_CYAN)} Press Enter for menu (or 'q' to quit) : ").strip().lower()
            if cont in {"q", "quit", "exit"}:
                return 0
            print()
    except (KeyboardInterrupt, EOFError):
        print()
        print(f"{_paint('[!]', _C_CORAL)} Session closed.")
        return 0
