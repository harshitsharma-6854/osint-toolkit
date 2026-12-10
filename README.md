# OSINT Toolkit (`osint-recon`)

A lightweight, zero-dependency Python **passive OSINT reconnaissance toolkit** built for authorized security assessments, defensive posture auditing, and learning how public internet metadata works.

> **Ethical Use Notice:** Only run reconnaissance against systems, domains, and assets you own or have explicit authorization to assess. This toolkit performs **passive** lookups (public DNS/DoH, RDAP, Certificate Transparency logs, single HTTP/TLS header checks, and offline file IOC extraction).

## Features

- **`domain`**: Runs concurrent passive recon on a domain:
  - **DNS & Mail Posture (`dns_recon`)**: Queries `A`, `AAAA`, `MX`, `NS`, `TXT`, `SOA`, `CAA`, and `_dmarc` via DNS-over-HTTPS (`cloudflare-dns.com` / `dns.google`), evaluating SPF & DMARC configuration.
  - **RDAP Ownership (`rdap_whois`)**: Retrieves structured registrar, registration/expiration dates, domain statuses, and nameservers via `rdap.org`.
  - **Certificate Transparency (`subdomain_ct`)**: Queries `crt.sh` for historical/active subdomains (with optional `--resolve-subdomains`).
  - **Web & TLS Audit (`web_tech`)**: Inspects TLS certificate validity/issuer/SANs, defensive HTTP headers (`HSTS`, `CSP`, `X-Frame-Options`, etc.), `robots.txt`, `security.txt`, and passive tech hints.
- **`ip`**: Classifies IPv4/IPv6 addresses, performs reverse DNS (`PTR`), and queries RDAP network block/country/entity info.
- **`email`**: Validates email syntax, identifies the mail provider from MX records, audits domain SPF/DMARC posture, and optionally checks public Gravatar presence.
- **`web`**: Standalone TLS, HTTP security header, and metadata inspection for any HTTP/HTTPS URL.
- **`ioc`**: Completely offline file inspector that computes MD5/SHA256 hashes and extracts URLs, emails, IPv4 addresses, and embedded hashes from logs or documents.
- **`ports`** *(authorized active audit)*: Rate-limited TCP port & service banner checker (defaults to 19 common ports or `--ports 22,80,8000-8010`, capped at 1024 ports; requires `--authorized` for non-loopback targets).
- **`tls`**: Audits supported TLS versions (`TLSv1.0`–`TLSv1.3`), negotiated cipher strength, and certificate expiry/SANs.
- **`web-audit`**: Checks CORS origin reflection, `Set-Cookie` hardening flags (`Secure`, `HttpOnly`, `SameSite`), security headers, and server technology disclosure.
- **Exports**: Terminal summary + `--json`, `--md`, and self-contained `--html` reports.

## Quick Start

### Interactive Menu (Recommended — just like Seeker's simple menu UI)

```bash
python3 osint.py
# or on Linux / Kali:
./run.sh
```

Or install the `osint-recon` command once so you can launch it from anywhere on Kali:

```bash
./install.sh
osint-recon
```

Pick `[1]`–`[8]` to run any individual tool, or **`[9] Run ALL Tools`** to run all applicable tools at the same time in parallel and export a combined report to `reports/`.

### Direct CLI Commands

You can also run subcommands directly (still zero third-party dependencies):

```bash
python3 osint.py modules
python3 osint.py domain example.com --md report.md --html report.html
python3 osint.py ip 1.1.1.1
python3 osint.py email security@example.com
python3 osint.py web https://example.com --json web.json
python3 osint.py ioc ./sample.log
python3 osint.py ports 127.0.0.1 --ports 22,80,8000-8010
python3 osint.py tls example.com
python3 osint.py web-audit https://example.com
```

Or install in editable mode in a virtual environment:

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install --no-build-isolation -e .
osint-recon --help
```

## Running Tests

```bash
PYTHONPATH=src python3 -m unittest discover -s tests -v
```
