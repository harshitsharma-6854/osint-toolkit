"""Safe HTTP/JSON helper utilities for passive OSINT queries."""

from __future__ import annotations

import json
import ssl
import urllib.error
import urllib.request
from dataclasses import dataclass
from typing import Any

USER_AGENT = "osint-toolkit/0.1.0 (+authorized-passive-recon)"


@dataclass
class HttpResponse:
    """Normalized HTTP response."""

    url: str
    status: int
    headers: dict[str, str]
    body: bytes
    error: str | None = None

    def text(self, encoding: str = "utf-8") -> str:
        return self.body.decode(encoding, errors="replace")


def fetch_url(
    url: str,
    *,
    method: str = "GET",
    headers: dict[str, str] | None = None,
    timeout: float = 10.0,
    max_bytes: int = 2_000_000,
) -> HttpResponse:
    """Perform a single bounded HTTP request with strict timeout and size cap."""
    req_headers = {"User-Agent": USER_AGENT}
    if headers:
        req_headers.update(headers)

    req = urllib.request.Request(url, headers=req_headers, method=method)
    ctx = ssl.create_default_context()

    try:
        with urllib.request.urlopen(req, timeout=timeout, context=ctx) as resp:
            raw = resp.read(max_bytes)
            norm_headers = {k.lower(): v for k, v in resp.headers.items()}
            return HttpResponse(
                url=resp.geturl(),
                status=getattr(resp, "status", 200),
                headers=norm_headers,
                body=raw,
            )
    except urllib.error.HTTPError as exc:
        raw = b""
        try:
            raw = exc.read(max_bytes)
        except Exception:
            pass
        norm_headers = {k.lower(): v for k, v in exc.headers.items()} if exc.headers else {}
        return HttpResponse(
            url=url,
            status=exc.code,
            headers=norm_headers,
            body=raw,
            error=f"HTTP {exc.code}: {exc.reason}",
        )
    except Exception as exc:
        return HttpResponse(
            url=url,
            status=0,
            headers={},
            body=b"",
            error=str(exc),
        )


def fetch_json(
    url: str,
    *,
    headers: dict[str, str] | None = None,
    timeout: float = 10.0,
    max_bytes: int = 2_000_000,
) -> tuple[Any | None, str | None]:
    """Fetch and decode JSON from an endpoint, returning (data, error)."""
    req_headers = {"Accept": "application/json"}
    if headers:
        req_headers.update(headers)

    resp = fetch_url(url, headers=req_headers, timeout=timeout, max_bytes=max_bytes)
    if resp.error and resp.status == 0:
        return None, resp.error
    if resp.status >= 400:
        return None, resp.error or f"HTTP {resp.status}"
    try:
        return json.loads(resp.text()), None
    except json.JSONDecodeError as exc:
        return None, f"Invalid JSON response: {exc}"
