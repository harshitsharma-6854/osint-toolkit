<p align="center">
  <img src="assets/banner.png" alt="OSINT-RECON Banner" width="840" />
</p>

<p align="center">
  <img src="assets/badge_python.svg" alt="Python 3.10+" />
  <img src="assets/badge_deps.svg" alt="Zero Dependencies" />
  <img src="assets/badge_os.svg" alt="Kali, macOS, Windows" />
  <img src="assets/badge_license.svg" alt="MIT License" />
</p>

<p align="center">
  <a href="#setup--launch-kali-linux-vs-windows"><img src="assets/btn_install.svg" alt="Install" /></a>
  <a href="#interactive-menu-overview"><img src="assets/btn_tools.svg" alt="Tools" /></a>
  <a href="#direct-cli-command-reference"><img src="assets/btn_usage.svg" alt="Usage" /></a>
  <a href="#demo"><img src="assets/btn_demo.svg" alt="Demo" /></a>
  <a href="#running-unit-tests"><img src="assets/btn_tests.svg" alt="Tests" /></a>
</p>

---

**OSINT-RECON** is a lightweight, **zero-dependency Python** passive OSINT reconnaissance and authorized security auditing toolkit. Built for security learning, defensive posture checks, and authorized assessments on **Kali Linux**, **macOS**, and **Windows**.

> **Ethical Use Notice:** Only run reconnaissance or audits against systems, domains, and hosts you own or have explicit written permission to assess. Active port audits on non-loopback targets require `--authorized` (or explicit interactive confirmation).

## What It Collects & Audits

- **Domain & DNS Intelligence:**
  - `A`, `AAAA`, `MX`, `NS`, `TXT`, `SOA`, and `CAA` records via DNS-over-HTTPS (DoH)
  - Mail-spoofing posture (`SPF` and `_dmarc` policy analysis)
  - Domain ownership metadata via RDAP (registrar, dates, statuses, nameservers)
  - Passive subdomain discovery via Certificate Transparency logs (with optional DNS resolution)
- **Network, TLS & Web Security:**
  - IPv4/IPv6 classification, reverse DNS (`PTR`), and RDAP CIDR/network block lookup
  - Supported TLS protocol probing (`TLSv1.0`–`TLSv1.3`), cipher bit strength, and certificate expiry
  - CORS origin-reflection checks, `Set-Cookie` hardening flags (`Secure`, `HttpOnly`, `SameSite`), security headers, `robots.txt` / `security.txt`, and server header disclosure
  - Rate-limited TCP port & service banner audit (capped at `1024` ports per run)
- **Email, Offline Artifacts & Reporting:**
  - Mail provider detection from `MX` records + domain `SPF`/`DMARC` posture
  - Completely offline file hash calculation (`MD5`, `SHA-256`) and IOC extraction (`URLs`, `emails`, `IPv4`, `MD5`/`SHA-1`/`SHA-256`)
  - Exportable reports in **Terminal**, **JSON**, **Markdown**, and **HTML**

---

## Setup & Launch (Kali Linux vs. Windows)

| Action | Kali Linux / macOS (`bash` / `zsh`) | Windows (`PowerShell` / `CMD`) |
| :--- | :--- | :--- |
| **Clone repository** | `git clone https://github.com/harshitsharma-6854/osint-toolkit.git` | `git clone https://github.com/harshitsharma-6854/osint-toolkit.git` |
| **Enter folder** | `cd osint-toolkit` | `cd osint-toolkit` |
| **Launch interactive menu** | `python3 osint.py` *(or `./run.sh`)* | `python osint.py` *(or `py osint.py`)* |
| **Install command globally** | `./install.sh` *(then run `osint-recon`)* | `python -m venv .venv && .venv\Scripts\activate && pip install --no-build-isolation -e .` |
| **Virtual environment (optional)** | `python3 -m venv .venv && source .venv/bin/activate` | `python -m venv .venv && .venv\Scripts\Activate.ps1` |

*(On Kali Linux, if `~/.local/bin` is not already in your `PATH` after `./install.sh`, run `export PATH="$HOME/.local/bin:$PATH"`.)*

---

## Interactive Menu Overview

Run `python3 osint.py` (Kali/macOS) or `python osint.py` (Windows) with no arguments to open the interactive menu:

| Option | Tool | What It Does | Example Input |
| :--- | :--- | :--- | :--- |
| **`[1]`** | **Domain Recon** | Concurrent DNS records, RDAP ownership, CT subdomains, and web/TLS snapshot | `example.com` |
| **`[2]`** | **IP Intelligence** | IPv4/IPv6 classification, reverse DNS (`PTR`), and RDAP network block/CIDR | `1.1.1.1` |
| **`[3]`** | **Email OSINT** | Mail provider detection via MX, SPF/DMARC posture, and public avatar check | `security@example.com` |
| **`[4]`** | **Web & Tech Info** | TLS certificate snapshot, HTTP status/title, security headers, `robots.txt`/`security.txt`, tech hints | `https://example.com` |
| **`[5]`** | **TLS / Cipher Audit** | Supported TLS versions (`TLSv1.0`–`TLSv1.3`), cipher bit strength, and certificate expiry | `example.com` |
| **`[6]`** | **Web Security Audit** | CORS origin reflection, `Set-Cookie` flags (`Secure`, `HttpOnly`, `SameSite`), and header disclosure | `https://example.com` |
| **`[7]`** | **Port & Banner Audit** | Rate-limited TCP port check & banner grab (capped at 1024 ports; requires confirmation off localhost) | `127.0.0.1` |
| **`[8]`** | **Offline IOC Extract** | Offline file MD5/SHA-256 hashes + extraction of URLs, emails, IPv4s, and hashes | `report.md` |
| **`[9]`** | **Run ALL Tools** | Executes all applicable OSINT and audit tools simultaneously on a target | `example.com` |
| **`[0]`** | **Exit** | Closes the interactive session | `0` |

---

## Direct CLI Command Reference

*(If you ran `./install.sh` on Kali or `pip install -e .` in a Windows venv, you can replace `python3 osint.py` / `python osint.py` with `osint-recon`.)*

| Task | Kali Linux / macOS | Windows (`PowerShell` / `CMD`) |
| :--- | :--- | :--- |
| **Show help** | `python3 osint.py --help` | `python osint.py --help` |
| **Show version** | `python3 osint.py --version` | `python osint.py --version` |
| **List modules** | `python3 osint.py modules` | `python osint.py modules` |
| **Open interactive menu** | `python3 osint.py -i` | `python osint.py -i` |
| **Full domain recon** | `python3 osint.py domain example.com` | `python osint.py domain example.com` |
| **Domain recon + resolve subdomains** | `python3 osint.py domain example.com --resolve-subdomains` | `python osint.py domain example.com --resolve-subdomains` |
| **Specific domain modules only** | `python3 osint.py domain example.com --modules dns,rdap` | `python osint.py domain example.com --modules dns,rdap` |
| **IP lookup** | `python3 osint.py ip 8.8.8.8` | `python osint.py ip 8.8.8.8` |
| **Email audit** | `python3 osint.py email security@example.com` | `python osint.py email security@example.com` |
| **Email audit (skip avatar check)** | `python3 osint.py email security@example.com --no-gravatar` | `python osint.py email security@example.com --no-gravatar` |
| **Web & tech fingerprint** | `python3 osint.py web https://example.com` | `python osint.py web https://example.com` |
| **TLS version & cipher audit** | `python3 osint.py tls example.com --port 443` | `python osint.py tls example.com --port 443` |
| **CORS, cookie & header audit** | `python3 osint.py web-audit https://example.com` | `python osint.py web-audit https://example.com` |
| **Localhost port & banner audit** | `python3 osint.py ports 127.0.0.1 --ports 22,80,8000-8010` | `python osint.py ports 127.0.0.1 --ports 22,80,8000-8010` |
| **Authorized remote port audit** | `python3 osint.py ports target.local --authorized --ports 22,80,443` | `python osint.py ports target.local --authorized --ports 22,80,443` |
| **Offline IOC & hash extraction** | `python3 osint.py ioc ./sample.log` | `python osint.py ioc .\sample.log` |
| **Run ALL tools in parallel** | `python3 osint.py all example.com --resolve-subdomains` | `python osint.py all example.com --resolve-subdomains` |
| **Run ALL tools + exports** | `python3 osint.py all example.com --md out.md --html out.html --json out.json` | `python osint.py all example.com --md out.md --html out.html --json out.json` |

---

## Flags & Report Export Options

| Flag | Applies To | Description |
| :--- | :--- | :--- |
| `--json <file>` | All scan commands | Save structured JSON output to `<file>` |
| `--md <file>` | All scan commands | Save a Markdown report to `<file>` |
| `--html <file>` | All scan commands | Save a self-contained dark-themed HTML report to `<file>` |
| `--timeout <sec>` | All network commands | Per-request timeout in seconds (default: `10.0`) |
| `--modules <list>` | `domain` | Comma-separated subset from `dns,rdap,ct,web` |
| `--resolve-subdomains` | `domain`, `all` | Resolve up to 50 discovered CT subdomains via DNS |
| `--no-gravatar` | `email` | Skip the public avatar hash check |
| `--port <num>` | `tls` | Target TLS port (default: `443`) |
| `--ports <spec>` | `ports`, `all` | Ports/ranges such as `22,80,8000-8010` (max `1024` ports) |
| `--delay <sec>` | `ports` | Delay between probes per worker in seconds (default: `0.02`) |
| `--no-banner` | `ports` | Skip banner grabbing on open ports |
| `--authorized` | `ports`, `all` | Confirm authorization for port checks on non-loopback targets |
| `--email <addr>` | `all` | Include email posture check inside the parallel suite |
| `--ioc <file>` | `all` | Include offline file IOC extraction inside the parallel suite |
| `-i`, `--interactive` | Global | Launch the interactive terminal menu |

---

## Demo

<p align="center">
  <img src="assets/demo.png" alt="OSINT-RECON Interactive Terminal Demo" width="780" />
</p>

---

## Running Unit Tests

| Platform | Command |
| :--- | :--- |
| **Kali Linux / macOS** | `PYTHONPATH=src python3 -m unittest discover -s tests -v` |
| **Windows (PowerShell)** | `$env:PYTHONPATH="src"; python -m unittest discover -s tests -v` |
| **Windows (CMD)** | `set PYTHONPATH=src && python -m unittest discover -s tests -v` |

---

## License

This project is licensed under the **MIT License** — see the [LICENSE](LICENSE) file for details.
