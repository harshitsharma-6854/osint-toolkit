"""Terminal, JSON, Markdown, and HTML reporting for OSINT reconnaissance."""

from __future__ import annotations

import html
import json
import os
import sys
from pathlib import Path
from typing import Any

from osint_toolkit.models import Finding, ModuleResult, ReconReport

_SEV_ORDER = {"high": 0, "medium": 1, "low": 2, "info": 3}


def _supports_color() -> bool:
    if os.environ.get("NO_COLOR"):
        return False
    return sys.stdout.isatty()


def _c(text: str, code: str, *, color: bool) -> str:
    if not color:
        return text
    return f"\033[{code}m{text}\033[0m"


def _format_value(value: Any, max_items: int = 12) -> str:
    if value is None:
        return "None"
    if isinstance(value, list):
        if not value:
            return "[]"
        shown = [str(v) for v in value[:max_items]]
        suffix = f" (+{len(value) - max_items} more)" if len(value) > max_items else ""
        return ", ".join(shown) + suffix
    if isinstance(value, dict):
        parts = [f"{k}={v}" for k, v in list(value.items())[:max_items]]
        suffix = f" (+{len(value) - max_items} more)" if len(value) > max_items else ""
        return "; ".join(parts) + suffix
    return str(value)


def render_terminal(report: ReconReport, *, force_color: bool | None = None) -> str:
    """Render a concise, readable terminal summary of a ReconReport."""
    color = _supports_color() if force_color is None else force_color
    lines: list[str] = []

    banner = f"=== OSINT RECON REPORT :: {report.target} ({report.target_type}) ==="
    lines.append(_c(banner, "1;38;5;141", color=color))
    lines.append(f"Generated (UTC): {report.generated_at}")
    lines.append("")

    for res in report.results:
        status_color = "38;5;39" if res.status == "ok" else ("38;5;215" if res.status == "partial" else "38;5;203")
        header = f"[{res.module}] status={res.status} ({res.duration_ms}ms)"
        lines.append(_c(header, f"1;{status_color}", color=color))
        if res.summary:
            lines.append(f"  Summary: {res.summary}")

        sorted_findings = sorted(
            res.findings, key=lambda f: _SEV_ORDER.get(f.severity, 9)
        )
        for f in sorted_findings:
            sev_tag = f.severity.upper()
            sev_color = (
                "38;5;203" if f.severity == "high" else ("38;5;215" if f.severity == "medium" else ("38;5;117" if f.severity == "low" else "38;5;250"))
            )
            tag = _c(f"[{sev_tag}]", sev_color, color=color)
            lines.append(f"  {tag} {f.title}: {_format_value(f.value)}")
            if f.details:
                lines.append(f"      -> {f.details}")

        for err in res.errors:
            lines.append(_c(f"  [ERROR] {err}", "31", color=color))
        lines.append("")

    return "\n".join(lines).rstrip() + "\n"


def render_markdown(report: ReconReport) -> str:
    """Render a ReconReport as a clean Markdown document."""
    lines: list[str] = [
        f"# OSINT Reconnaissance Report: `{report.target}`",
        "",
        f"- **Target Type:** `{report.target_type}`",
        f"- **Generated (UTC):** `{report.generated_at}`",
        f"- **Modules Executed:** {len(report.results)}",
        "",
    ]

    for res in report.results:
        lines.append(f"## Module: `{res.module}` (`{res.status}`, {res.duration_ms} ms)")
        lines.append("")
        if res.summary:
            lines.append(f"**Summary:** {res.summary}")
            lines.append("")

        if res.findings:
            lines.append("| Severity | Category | Finding | Value | Details |")
            lines.append("| --- | --- | --- | --- | --- |")
            for f in res.findings:
                val = _format_value(f.value, max_items=20).replace("|", "\\|").replace("\n", " ")
                det = f.details.replace("|", "\\|").replace("\n", " ")
                lines.append(
                    f"| `{f.severity}` | `{f.category}` | {f.title} | `{val}` | {det} |"
                )
            lines.append("")

        if res.errors:
            lines.append("**Errors:**")
            for err in res.errors:
                lines.append(f"- `{err}`")
            lines.append("")

    return "\n".join(lines)


def render_html(report: ReconReport) -> str:
    """Render a self-contained dark-themed HTML report."""
    sections: list[str] = []
    for res in report.results:
        rows = []
        for f in res.findings:
            val_esc = html.escape(_format_value(f.value, max_items=25))
            det_esc = html.escape(f.details)
            sev = html.escape(f.severity)
            rows.append(
                f"<tr><td><span class='badge {sev}'>{sev.upper()}</span></td>"
                f"<td>{html.escape(f.category)}</td>"
                f"<td>{html.escape(f.title)}</td>"
                f"<td><code>{val_esc}</code></td>"
                f"<td>{det_esc}</td></tr>"
            )
        err_html = ""
        if res.errors:
            items = "".join(f"<li><code>{html.escape(e)}</code></li>" for e in res.errors)
            err_html = f"<div class='errors'><strong>Errors:</strong><ul>{items}</ul></div>"

        table_html = (
            "<table><thead><tr><th>Severity</th><th>Category</th><th>Finding</th>"
            "<th>Value</th><th>Details</th></tr></thead>"
            f"<tbody>{''.join(rows)}</tbody></table>"
            if rows
            else "<p class='muted'>No findings.</p>"
        )
        sections.append(
            f"<section class='card'>"
            f"<h2>{html.escape(res.module)} "
            f"<span class='status {html.escape(res.status)}'>{html.escape(res.status)}</span>"
            f"<span class='time'>{res.duration_ms} ms</span></h2>"
            f"<p>{html.escape(res.summary)}</p>"
            f"{table_html}{err_html}</section>"
        )

    return f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width, initial-scale=1" />
<title>OSINT Report - {html.escape(report.target)}</title>
<style>
  body {{ font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; background:#0f172a; color:#e2e8f0; margin:0; padding:2rem; }}
  .wrap {{ max-width:1100px; margin:0 auto; }}
  h1 {{ color:#38bdf8; margin-bottom:0.25rem; }}
  .meta {{ color:#94a3b8; margin-bottom:1.5rem; font-size:0.95rem; }}
  .card {{ background:#1e293b; border:1px solid #334155; border-radius:10px; padding:1.25rem; margin-bottom:1.25rem; }}
  h2 {{ margin-top:0; font-size:1.15rem; display:flex; align-items:center; gap:0.6rem; }}
  .time {{ margin-left:auto; color:#94a3b8; font-size:0.85rem; font-weight:normal; }}
  .status, .badge {{ padding:0.15rem 0.5rem; border-radius:999px; font-size:0.75rem; font-weight:600; }}
  .ok {{ background:#065f46; color:#6ee7b7; }}
  .partial {{ background:#78350f; color:#fcd34d; }}
  .error {{ background:#7f1d1d; color:#fca5a5; }}
  .high {{ background:#7f1d1d; color:#fecaca; }}
  .medium {{ background:#78350f; color:#fde68a; }}
  .low {{ background:#1e3a8a; color:#bfdbfe; }}
  .info {{ background:#334155; color:#cbd5e1; }}
  table {{ width:100%; border-collapse:collapse; margin-top:0.75rem; font-size:0.9rem; }}
  th, td {{ text-align:left; padding:0.55rem; border-bottom:1px solid #334155; vertical-align:top; }}
  th {{ color:#94a3b8; font-weight:600; }}
  code {{ background:#0f172a; padding:0.1rem 0.35rem; border-radius:4px; word-break:break-word; }}
  .errors {{ margin-top:0.75rem; color:#fca5a5; }}
  .muted {{ color:#94a3b8; }}
</style>
</head>
<body>
  <div class="wrap">
    <h1>OSINT Reconnaissance Report: {html.escape(report.target)}</h1>
    <div class="meta">Target type: <code>{html.escape(report.target_type)}</code> &middot; Generated (UTC): <code>{html.escape(report.generated_at)}</code></div>
    {''.join(sections)}
  </div>
</body>
</html>
"""


def write_outputs(
    report: ReconReport,
    *,
    json_path: str | None = None,
    md_path: str | None = None,
    html_path: str | None = None,
) -> list[str]:
    """Write requested report files and return written paths."""
    written: list[str] = []
    if json_path:
        p = Path(json_path)
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(json.dumps(report.to_dict(), indent=2), encoding="utf-8")
        written.append(str(p))
    if md_path:
        p = Path(md_path)
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(render_markdown(report), encoding="utf-8")
        written.append(str(p))
    if html_path:
        p = Path(html_path)
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(render_html(report), encoding="utf-8")
        written.append(str(p))
    return written
