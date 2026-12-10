"""Unit tests for osint_toolkit."""

from __future__ import annotations

import json
import socket
import tempfile
import threading
import unittest
from pathlib import Path
from unittest.mock import patch

from osint_toolkit.cli import main
from osint_toolkit.http_client import HttpResponse
from osint_toolkit.interactive import run_all_tools_on_target, run_interactive
from osint_toolkit.models import Finding, ModuleResult, ReconReport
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
from osint_toolkit.reporter import render_html, render_markdown, render_terminal, write_outputs
from osint_toolkit.validators import (
    normalize_domain,
    normalize_url,
    validate_email,
    validate_ip,
)


class ValidatorTests(unittest.TestCase):
    def test_normalize_domain(self) -> None:
        self.assertEqual(normalize_domain("HTTPS://Sub.Example.COM/path:443"), "sub.example.com")
        self.assertEqual(normalize_domain("example.org."), "example.org")
        with self.assertRaises(ValueError):
            normalize_domain("not_a_domain")

    def test_validate_ip(self) -> None:
        self.assertEqual(str(validate_ip("1.1.1.1")), "1.1.1.1")
        self.assertEqual(str(validate_ip("2606:4700:4700::1111")), "2606:4700:4700::1111")
        with self.assertRaises(ValueError):
            validate_ip("999.999.999.999")

    def test_validate_email(self) -> None:
        email, domain = validate_email("  Alice@Example.COM ")
        self.assertEqual(email, "alice@example.com")
        self.assertEqual(domain, "example.com")
        with self.assertRaises(ValueError):
            validate_email("invalid-email")

    def test_normalize_url(self) -> None:
        self.assertEqual(normalize_url("example.com"), "https://example.com")
        self.assertEqual(normalize_url("http://example.com/test"), "http://example.com/test")
        with self.assertRaises(ValueError):
            normalize_url("ftp://example.com")


class ModuleUnitTests(unittest.TestCase):
    def test_ct_subdomain_extraction(self) -> None:
        entries = [
            {"name_value": "*.example.com\napi.example.com"},
            {"name_value": "api.example.com\notherdomain.net"},
            {"name_value": "dev.example.com"},
        ]
        result = subdomain_ct.extract_subdomains_from_entries(entries, "example.com")
        self.assertEqual(result, ["api.example.com", "dev.example.com", "example.com"])

        cs_entries = [
            {"dns_names": ["*.example.com", "www.example.com", "unrelated.org"]},
            {"dns_names": ["api.example.com"]},
        ]
        cs_result = subdomain_ct.extract_subdomains_from_certspotter(cs_entries, "example.com")
        self.assertEqual(cs_result, ["api.example.com", "example.com", "www.example.com"])

        ht_result = subdomain_ct.extract_subdomains_from_hackertarget(
            "www.example.com,93.184.216.34\nmail.example.com,93.184.216.35\n",
            "example.com",
        )
        self.assertEqual(ht_result, ["mail.example.com", "www.example.com"])

    def test_ct_fallback_chain(self) -> None:
        with (
            patch(
                "osint_toolkit.modules.subdomain_ct._query_certspotter",
                return_value=(None, "certspotter: timeout"),
            ),
            patch(
                "osint_toolkit.modules.subdomain_ct._query_crt_sh",
                return_value=(None, "crt.sh: timeout"),
            ),
            patch(
                "osint_toolkit.modules.subdomain_ct._query_hackertarget",
                return_value=(["www.example.com"], None),
            ),
        ):
            res = subdomain_ct.run("example.com")
            self.assertEqual(res.status, "ok")
            self.assertEqual(res.data["sources"], ["hackertarget"])
            self.assertEqual(res.data["subdomains"], ["www.example.com"])

    def test_detect_technologies(self) -> None:
        headers = {
            "server": "cloudflare",
            "cf-ray": "abc123",
            "x-powered-by": "Express",
        }
        html = '<html><head><meta name="generator" content="WordPress 6.5"></head><body>/_next/static/</body></html>'
        hints = web_tech.detect_technologies(headers, html)
        self.assertIn("CDN/WAF: Cloudflare", hints)
        self.assertIn("Generator: WordPress 6.5", hints)
        self.assertIn("Framework: Next.js", hints)

    def test_mail_provider_detection(self) -> None:
        self.assertEqual(
            email_osint.detect_mail_provider(["10 aspmx.l.google.com."]),
            "Google Workspace / Gmail",
        )
        self.assertEqual(
            email_osint.detect_mail_provider(["0 example-com.mail.protection.outlook.com."]),
            "Microsoft 365 / Exchange Online",
        )
        self.assertEqual(email_osint.detect_mail_provider([]), "No MX Records")

    def test_ioc_extractor_offline(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            sample = Path(tmp) / "alerts.log"
            sample.write_text(
                "\n".join(
                    [
                        "GET https://malicious.example.test/payload.bin from 203.0.113.42",
                        "Contact: soc@example.org bad_ip=999.1.1.1",
                        "SHA256: " + ("a" * 64),
                        "MD5: " + ("b" * 32),
                    ]
                ),
                encoding="utf-8",
            )
            res = ioc_extractor.run(str(sample))
            self.assertEqual(res.status, "ok")
            iocs = res.data["iocs"]
            self.assertEqual(iocs["urls"], ["https://malicious.example.test/payload.bin"])
            self.assertEqual(iocs["ipv4"], ["203.0.113.42"])
            self.assertEqual(iocs["emails"], ["soc@example.org"])
            self.assertEqual(iocs["sha256"], ["a" * 64])
            self.assertEqual(iocs["md5"], ["b" * 32])

    def test_dns_recon_mocked(self) -> None:
        def fake_fetch_json(url: str, **_kwargs):
            if "type=A" in url:
                return {"Answer": [{"data": "93.184.216.34"}]}, None
            if "type=TXT" in url and "_dmarc" not in url:
                return {"Answer": [{"data": '"v=spf1 -all"'}]}, None
            if "_dmarc" in url:
                return {"Answer": [{"data": '"v=DMARC1; p=reject;"'}]}, None
            return {"Answer": []}, None

        with patch("osint_toolkit.modules.dns_recon.fetch_json", side_effect=fake_fetch_json):
            res = dns_recon.run("example.com")
            self.assertEqual(res.status, "ok")
            self.assertEqual(res.data["records"]["A"], ["93.184.216.34"])
            titles = [f.title for f in res.findings]
            self.assertIn("SPF Record", titles)
            self.assertIn("DMARC Record", titles)

    def test_rdap_domain_mocked(self) -> None:
        payload = {
            "handle": "DOMAIN-1",
            "ldhName": "EXAMPLE.COM",
            "status": ["client transfer prohibited"],
            "events": [{"eventAction": "registration", "eventDate": "1995-08-14T04:00:00Z"}],
            "nameservers": [{"ldhName": "A.IANA-SERVERS.NET"}],
            "entities": [
                {
                    "roles": ["registrar"],
                    "vcardArray": ["vcard", [["fn", {}, "text", "Example Registrar Inc."]]],
                }
            ],
        }
        with patch("osint_toolkit.modules.rdap_whois.fetch_json", return_value=(payload, None)):
            res = rdap_whois.run_domain("example.com")
            self.assertEqual(res.status, "ok")
            self.assertEqual(res.data["registrar"], "Example Registrar Inc.")
            self.assertEqual(res.data["nameservers"], ["a.iana-servers.net"])

    def test_ip_asn_private_ip_skips_rdap(self) -> None:
        res = ip_asn.run("192.168.1.1")
        self.assertEqual(res.status, "ok")
        self.assertTrue(res.data["classification"]["is_private"])
        self.assertEqual(res.data["rdap"], {})

    def test_web_tech_mocked(self) -> None:
        tls_mock = {
            "tls_version": "TLSv1.3",
            "cipher": "TLS_AES_256_GCM_SHA384",
            "subject_cn": "example.com",
            "issuer_cn": "DigiCert",
            "issuer_org": "DigiCert Inc",
            "not_before": "Jan 01 00:00:00 2026 GMT",
            "not_after": "Dec 31 23:59:59 2026 GMT",
            "days_remaining": 120,
            "san_count": 1,
            "sans": ["example.com"],
        }

        def fake_fetch(url: str, **_kwargs) -> HttpResponse:
            if url.endswith("/robots.txt"):
                return HttpResponse(url=url, status=200, headers={}, body=b"User-agent: *\nDisallow:")
            if url.endswith("/security.txt"):
                return HttpResponse(url=url, status=404, headers={}, body=b"")
            return HttpResponse(
                url=url,
                status=200,
                headers={
                    "strict-transport-security": "max-age=31536000",
                    "content-security-policy": "default-src 'self'",
                    "server": "nginx",
                },
                body=b"<html><title>Example Domain</title></html>",
            )

        with (
            patch("osint_toolkit.modules.web_tech.inspect_tls", return_value=(tls_mock, None)),
            patch("osint_toolkit.modules.web_tech.fetch_url", side_effect=fake_fetch),
        ):
            res = web_tech.run("https://example.com")
            self.assertEqual(res.status, "ok")
            self.assertEqual(res.data["title"], "Example Domain")
            self.assertTrue(res.data["robots_txt"])
            self.assertFalse(res.data["security_txt"])
            self.assertIn("strict-transport-security", res.data["security_headers_present"])


class ReportingAndCliTests(unittest.TestCase):
    def test_report_rendering_and_exports(self) -> None:
        report = ReconReport(
            target="example.com",
            target_type="domain",
            results=[
                ModuleResult(
                    module="dns_recon",
                    target="example.com",
                    status="ok",
                    summary="Collected 1 record.",
                    findings=[
                        Finding(
                            category="dns",
                            title="A Records",
                            value=["93.184.216.34"],
                            severity="info",
                        )
                    ],
                    duration_ms=12,
                )
            ],
        )

        term = render_terminal(report, force_color=False)
        self.assertIn("OSINT RECON REPORT :: example.com", term)
        self.assertIn("93.184.216.34", term)

        md = render_markdown(report)
        self.assertIn("# OSINT Reconnaissance Report: `example.com`", md)
        self.assertIn("93.184.216.34", md)

        html_out = render_html(report)
        self.assertIn("<title>OSINT Report - example.com</title>", html_out)

        with tempfile.TemporaryDirectory() as tmp:
            j = str(Path(tmp) / "r.json")
            m = str(Path(tmp) / "r.md")
            h = str(Path(tmp) / "r.html")
            written = write_outputs(report, json_path=j, md_path=m, html_path=h)
            self.assertEqual(len(written), 3)
            parsed = json.loads(Path(j).read_text(encoding="utf-8"))
            self.assertEqual(parsed["target"], "example.com")

    def test_cli_modules_and_ioc_end_to_end(self) -> None:
        self.assertEqual(main(["modules"]), 0)
        with tempfile.TemporaryDirectory() as tmp:
            sample = Path(tmp) / "test.txt"
            sample.write_text("See https://example.org and 198.51.100.5", encoding="utf-8")
            out_json = Path(tmp) / "ioc.json"
            rc = main(["ioc", str(sample), "--json", str(out_json)])
            self.assertEqual(rc, 0)
            data = json.loads(out_json.read_text(encoding="utf-8"))
            self.assertEqual(data["results"][0]["data"]["iocs"]["ipv4"], ["198.51.100.5"])

    def test_cli_invalid_domain_returns_2(self) -> None:
        self.assertEqual(main(["domain", "invalid domain"]), 2)

    def test_port_audit_parse_and_local_socket(self) -> None:
        self.assertEqual(port_audit.parse_ports("22,80-82"), [22, 80, 81, 82])
        with self.assertRaises(ValueError):
            port_audit.parse_ports("1-2000")

        srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        srv.bind(("127.0.0.1", 0))
        srv.listen(1)
        port = srv.getsockname()[1]

        def _accept() -> None:
            conn, _ = srv.accept()
            with conn:
                conn.sendall(b"HELLO-BANNER\r\n")

        t = threading.Thread(target=_accept, daemon=True)
        t.start()
        try:
            res = port_audit.run("127.0.0.1", ports_spec=str(port), timeout=1.0, delay=0.0)
            self.assertEqual(res.status, "ok")
            self.assertEqual(len(res.data["open_ports"]), 1)
            self.assertEqual(res.data["open_ports"][0]["port"], port)
            self.assertEqual(res.data["open_ports"][0]["banner"], "HELLO-BANNER")
        finally:
            srv.close()
            t.join(timeout=1.0)

    def test_cli_ports_requires_authorized_for_remote(self) -> None:
        self.assertEqual(main(["ports", "example.com"]), 2)

    def test_tls_audit_flags_deprecated_and_expiry(self) -> None:
        cert_mock = {
            "default_version": "TLSv1.2",
            "default_cipher": "ECDHE-RSA-AES128-GCM-SHA256",
            "cipher_bits": 128,
            "subject_cn": "example.com",
            "issuer_cn": "Test CA",
            "issuer_org": "Test Org",
            "not_before": "Jan 01 00:00:00 2026 GMT",
            "not_after": "Jan 05 00:00:00 2026 GMT",
            "days_remaining": 5,
            "sans": ["example.com"],
        }

        def fake_probe(_host: str, _port: int, ver, **_kwargs):
            name = ver.name
            if name in ("TLSv1_2", "TLSv1"):
                return True, "AES128"
            return False, None

        with (
            patch("osint_toolkit.modules.tls_audit._read_cert_details", return_value=(cert_mock, None)),
            patch("osint_toolkit.modules.tls_audit._probe_tls_version", side_effect=fake_probe),
        ):
            res = tls_audit.run("example.com")
            self.assertEqual(res.status, "ok")
            self.assertIn("TLSv1.0", res.data["deprecated_versions"])
            titles = [f.title for f in res.findings]
            self.assertIn("Deprecated TLS Versions Enabled", titles)
            self.assertIn("TLS 1.3 Not Observed", titles)

    def test_http_audit_cors_and_cookies(self) -> None:
        raw_headers = [
            ("Access-Control-Allow-Origin", "https://untrusted-audit.example"),
            ("Access-Control-Allow-Credentials", "true"),
            ("Set-Cookie", "session=abc; Path=/"),
            ("Set-Cookie", "prefs=1; Secure; HttpOnly; SameSite=Lax"),
            ("Server", "nginx/1.24"),
        ]
        with patch(
            "osint_toolkit.modules.http_audit._send_raw_request",
            return_value=(200, raw_headers, None),
        ):
            res = http_audit.run("https://example.com")
            self.assertEqual(res.status, "ok")
            self.assertEqual(res.data["cors"]["assessment"], "reflected-with-credentials")
            self.assertEqual(len(res.data["cookies"]), 2)
            self.assertEqual(
                res.data["cookies"][0]["missing_flags"],
                ["Secure", "HttpOnly", "SameSite"],
            )
            self.assertEqual(res.data["cookies"][1]["missing_flags"], [])

    def test_interactive_menu_ioc_and_exit(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            sample = Path(tmp) / "note.txt"
            sample.write_text("url https://example.org ip 203.0.113.9", encoding="utf-8")
            answers = iter(["8", str(sample), "none", "q"])
            rc = run_interactive(input_fn=lambda _prompt: next(answers))
            self.assertEqual(rc, 0)

    def test_interactive_menu_remote_ports_abort_without_permission(self) -> None:
        answers = iter(["7", "example.com", "n", "", "0"])
        rc = run_interactive(input_fn=lambda _prompt: next(answers))
        self.assertEqual(rc, 0)

    def test_run_all_tools_parallel_suite(self) -> None:
        stub = lambda mod, target: ModuleResult(module=mod, target=target, status="ok", summary="ok")
        with tempfile.TemporaryDirectory() as tmp:
            sample = Path(tmp) / "ioc.txt"
            sample.write_text("https://example.org", encoding="utf-8")
            with (
                patch("osint_toolkit.interactive.dns_recon.run", side_effect=lambda d, **_kw: stub("dns_recon", d)),
                patch("osint_toolkit.interactive.rdap_whois.run_domain", side_effect=lambda d, **_kw: stub("rdap_whois", d)),
                patch("osint_toolkit.interactive.subdomain_ct.run", side_effect=lambda d, **_kw: stub("subdomain_ct", d)),
                patch("osint_toolkit.interactive.tls_audit.run", side_effect=lambda h, **_kw: stub("tls_audit", h)),
                patch("osint_toolkit.interactive.web_tech.run", side_effect=lambda u, **_kw: stub("web_tech", u)),
                patch("osint_toolkit.interactive.http_audit.run", side_effect=lambda u, **_kw: stub("http_audit", u)),
                patch("osint_toolkit.interactive.ip_asn.run", side_effect=lambda ip, **_kw: stub("ip_asn", ip)),
                patch("osint_toolkit.interactive.port_audit.run", side_effect=lambda h, **_kw: stub("port_audit", h)),
                patch("osint_toolkit.interactive.email_osint.run", side_effect=lambda e, **_kw: stub("email_osint", e)),
                patch("osint_toolkit.interactive.socket.gethostbyname", return_value="93.184.216.34"),
            ):
                report = run_all_tools_on_target(
                    "example.com",
                    include_ports=True,
                    email_target="sec@example.com",
                    ioc_file=str(sample),
                )
                mods = {r.module for r in report.results}
                self.assertEqual(
                    mods,
                    {
                        "dns_recon",
                        "rdap_whois",
                        "subdomain_ct",
                        "tls_audit",
                        "web_tech",
                        "http_audit",
                        "ip_asn",
                        "port_audit",
                        "email_osint",
                        "ioc_extractor",
                    },
                )

    def test_interactive_menu_option_9_loopback(self) -> None:
        stub = lambda mod, target: ModuleResult(module=mod, target=target, status="ok", summary="ok")
        with (
            patch("osint_toolkit.interactive.web_tech.run", side_effect=lambda u, **_kw: stub("web_tech", u)),
            patch("osint_toolkit.interactive.http_audit.run", side_effect=lambda u, **_kw: stub("http_audit", u)),
            patch("osint_toolkit.interactive.ip_asn.run", side_effect=lambda ip, **_kw: stub("ip_asn", ip)),
            patch("osint_toolkit.interactive.port_audit.run", side_effect=lambda h, **_kw: stub("port_audit", h)),
        ):
            # 9 -> target 127.0.0.1 -> include local ports y -> skip email -> skip ioc -> save none -> quit
            answers = iter(["9", "127.0.0.1", "y", "", "", "none", "q"])
            rc = run_interactive(input_fn=lambda _prompt: next(answers))
            self.assertEqual(rc, 0)


if __name__ == "__main__":
    unittest.main()
