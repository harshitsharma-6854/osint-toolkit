"""Command-line interface for osint-recon."""

from __future__ import annotations

import argparse
import sys
from concurrent.futures import ThreadPoolExecutor

from osint_toolkit import __version__
from osint_toolkit.interactive import run_all_tools_on_target, run_interactive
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

ETHICAL_NOTICE = (
    "Passive OSINT Toolkit (Authorized & Educational Use Only).\n"
    "Only assess targets you own or have explicit permission to evaluate."
)

AVAILABLE_MODULES = {
    "dns": "DNS records (A/AAAA/MX/NS/TXT/SOA/CAA) & SPF/DMARC posture via DoH",
    "rdap": "Domain or IP registration & network ownership via RDAP",
    "ct": "Passive subdomain discovery via crt.sh Certificate Transparency logs",
    "web": "TLS certificate, HTTP security headers, tech hints, robots/security.txt",
    "ip": "IPv4/IPv6 classification, reverse DNS (PTR), and RDAP network block",
    "email": "Email MX provider detection, SPF/DMARC posture, public Gravatar check",
    "ioc": "Offline file hash & IOC extraction (URLs, emails, IPv4, MD5/SHA1/SHA256)",
    "ports": "Rate-limited TCP port & service banner audit (requires --authorized off localhost)",
    "tls": "TLS protocol version (1.0-1.3), cipher strength, and certificate auditor",
    "web-audit": "CORS origin reflection, cookie flag (Secure/HttpOnly/SameSite), and header audit",
}


def _add_export_flags(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--json", dest="json_path", help="Write JSON report to path")
    parser.add_argument("--md", dest="md_path", help="Write Markdown report to path")
    parser.add_argument("--html", dest="html_path", help="Write HTML report to path")
    parser.add_argument(
        "--timeout",
        type=float,
        default=10.0,
        help="Per-request network timeout in seconds (default: 10.0)",
    )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="osint-recon",
        description=ETHICAL_NOTICE,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    parser.add_argument(
        "-i",
        "--interactive",
        action="store_true",
        help="Launch interactive Kali-style terminal menu (default when no command is given)",
    )

    sub = parser.add_subparsers(dest="command")

    # domain command
    p_dom = sub.add_parser("domain", help="Run passive OSINT modules on a domain")
    p_dom.add_argument("target", help="Target domain (e.g. example.com)")
    p_dom.add_argument(
        "--modules",
        default="dns,rdap,ct,web",
        help="Comma-separated modules to run: dns,rdap,ct,web (default: dns,rdap,ct,web)",
    )
    p_dom.add_argument(
        "--resolve-subdomains",
        action="store_true",
        help="Resolve discovered CT subdomains via DNS (up to 50 hosts)",
    )
    _add_export_flags(p_dom)

    # ip command
    p_ip = sub.add_parser("ip", help="Run passive OSINT on an IPv4/IPv6 address")
    p_ip.add_argument("target", help="IPv4 or IPv6 address")
    _add_export_flags(p_ip)

    # email command
    p_email = sub.add_parser("email", help="Run passive OSINT on an email address")
    p_email.add_argument("target", help="Email address")
    p_email.add_argument(
        "--no-gravatar",
        action="store_true",
        help="Skip public Gravatar hash lookup",
    )
    _add_export_flags(p_email)

    # web command
    p_web = sub.add_parser("web", help="Inspect TLS certificate, HTTP headers, and metadata")
    p_web.add_argument("target", help="Target domain or HTTP(S) URL")
    _add_export_flags(p_web)

    # ioc command
    p_ioc = sub.add_parser("ioc", help="Offline IOC & hash extraction from a local file")
    p_ioc.add_argument("target", help="Path to local text/log/artifact file")
    _add_export_flags(p_ioc)

    # ports command (authorized active audit)
    p_ports = sub.add_parser(
        "ports",
        help="Rate-limited TCP port & banner audit (requires --authorized for remote hosts)",
    )
    p_ports.add_argument("target", help="Target hostname or IP address")
    p_ports.add_argument(
        "--ports",
        dest="ports_spec",
        default=None,
        help="Comma-separated ports/ranges (e.g. '22,80,8000-8010'; default: 19 common ports)",
    )
    p_ports.add_argument(
        "--delay",
        type=float,
        default=0.02,
        help="Delay in seconds between probes per worker (default: 0.02)",
    )
    p_ports.add_argument(
        "--no-banner",
        action="store_true",
        help="Skip grabbing service banners on open ports",
    )
    p_ports.add_argument(
        "--authorized",
        action="store_true",
        help="Confirm you own or have explicit permission to audit the remote target",
    )
    _add_export_flags(p_ports)

    # tls command
    p_tls = sub.add_parser("tls", help="Audit TLS versions, cipher strength, and certificate health")
    p_tls.add_argument("target", help="Target hostname or domain")
    p_tls.add_argument("--port", type=int, default=443, help="TLS port (default: 443)")
    _add_export_flags(p_tls)

    # web-audit command
    p_wa = sub.add_parser("web-audit", help="Audit CORS, cookie hardening flags, and HTTP headers")
    p_wa.add_argument("target", help="Target domain or HTTP(S) URL")
    _add_export_flags(p_wa)

    # all command
    p_all = sub.add_parser("all", help="Run all applicable OSINT and audit tools in parallel")
    p_all.add_argument("target", help="Target domain, URL, or IP address")
    p_all.add_argument("--resolve-subdomains", action="store_true", help="Resolve CT subdomains")
    p_all.add_argument(
        "--authorized",
        action="store_true",
        help="Include rate-limited TCP port audit for non-loopback targets",
    )
    p_all.add_argument("--ports", dest="ports_spec", default=None, help="Custom ports/ranges")
    p_all.add_argument("--email", dest="email_target", default=None, help="Optional email to audit")
    p_all.add_argument("--ioc", dest="ioc_file", default=None, help="Optional local file for IOCs")
    _add_export_flags(p_all)

    # modules command
    sub.add_parser("modules", help="List available passive OSINT and audit modules")

    return parser


def _run_domain(args: argparse.Namespace) -> ReconReport:
    domain = normalize_domain(args.target)
    requested = [m.strip().lower() for m in args.modules.split(",") if m.strip()]
    valid_domain_mods = {"dns", "rdap", "ct", "web"}
    unknown = [m for m in requested if m not in valid_domain_mods]
    if unknown:
        raise ValueError(
            f"Unsupported domain module(s): {', '.join(unknown)}. Choose from: dns, rdap, ct, web"
        )

    tasks = {}
    with ThreadPoolExecutor(max_workers=4) as pool:
        if "dns" in requested:
            tasks["dns"] = pool.submit(dns_recon.run, domain, timeout=args.timeout)
        if "rdap" in requested:
            tasks["rdap"] = pool.submit(rdap_whois.run_domain, domain, timeout=args.timeout)
        if "ct" in requested:
            tasks["ct"] = pool.submit(
                subdomain_ct.run,
                domain,
                resolve=args.resolve_subdomains,
                timeout=max(args.timeout, 15.0),
            )
        if "web" in requested:
            tasks["web"] = pool.submit(
                web_tech.run, f"https://{domain}", timeout=args.timeout
            )

    results: list[ModuleResult] = [tasks[m].result() for m in requested]
    return ReconReport(target=domain, target_type="domain", results=results)


def main(argv: list[str] | None = None) -> int:
    raw_argv = sys.argv[1:] if argv is None else argv
    if not raw_argv:
        return run_interactive()

    parser = build_parser()
    args = parser.parse_args(raw_argv)

    if getattr(args, "interactive", False) or not args.command:
        return run_interactive()

    if args.command == "modules":
        print("Available passive OSINT modules:")
        for name, desc in AVAILABLE_MODULES.items():
            print(f"  - {name:6s} : {desc}")
        return 0

    try:
        if args.command == "domain":
            report = _run_domain(args)
        elif args.command == "ip":
            ip_obj = validate_ip(args.target)
            report = ReconReport(
                target=str(ip_obj),
                target_type="ip",
                results=[ip_asn.run(str(ip_obj), timeout=args.timeout)],
            )
        elif args.command == "email":
            email, _ = validate_email(args.target)
            report = ReconReport(
                target=email,
                target_type="email",
                results=[
                    email_osint.run(
                        email,
                        check_gravatar=not args.no_gravatar,
                        timeout=args.timeout,
                    )
                ],
            )
        elif args.command == "web":
            url = normalize_url(args.target)
            report = ReconReport(
                target=url,
                target_type="web",
                results=[web_tech.run(url, timeout=args.timeout)],
            )
        elif args.command == "ioc":
            res = ioc_extractor.run(args.target)
            report = ReconReport(
                target=args.target,
                target_type="file",
                results=[res],
            )
        elif args.command == "ports":
            target_host = args.target.strip()
            try:
                target_host = str(validate_ip(target_host))
            except ValueError:
                if target_host.lower() != "localhost":
                    target_host = normalize_domain(target_host)

            if not port_audit.is_loopback_target(target_host) and not args.authorized:
                raise ValueError(
                    "Active port audit on non-loopback targets requires --authorized "
                    "to confirm explicit permission."
                )
            res = port_audit.run(
                target_host,
                ports_spec=args.ports_spec,
                timeout=min(args.timeout, 3.0),
                delay=max(0.0, args.delay),
                grab_banner=not args.no_banner,
            )
            report = ReconReport(
                target=target_host,
                target_type="ports",
                results=[res],
            )
        elif args.command == "tls":
            host = normalize_domain(args.target) if args.target.strip().lower() != "localhost" else "localhost"
            report = ReconReport(
                target=f"{host}:{args.port}",
                target_type="tls",
                results=[tls_audit.run(host, port=args.port, timeout=args.timeout)],
            )
        elif args.command == "web-audit":
            url = normalize_url(args.target)
            report = ReconReport(
                target=url,
                target_type="web-audit",
                results=[http_audit.run(url, timeout=args.timeout)],
            )
        elif args.command == "all":
            include_ports = port_audit.is_loopback_target(args.target.strip()) or args.authorized
            report = run_all_tools_on_target(
                args.target,
                resolve_subdomains=args.resolve_subdomains,
                include_ports=include_ports,
                ports_spec=args.ports_spec,
                email_target=args.email_target,
                ioc_file=args.ioc_file,
                timeout=args.timeout,
            )
        else:
            parser.print_help()
            return 2
    except ValueError as exc:
        print(f"Input error: {exc}", file=sys.stderr)
        return 2

    print(render_terminal(report), end="")

    written = write_outputs(
        report,
        json_path=args.json_path,
        md_path=args.md_path,
        html_path=args.html_path,
    )
    for path in written:
        print(f"Saved report: {path}")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
