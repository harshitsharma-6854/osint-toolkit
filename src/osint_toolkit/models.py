"""Shared data models for OSINT reconnaissance findings and reports."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from typing import Any


@dataclass
class Finding:
    """Single observation or security-relevant item discovered by a module."""

    category: str
    title: str
    value: Any
    severity: str = "info"  # info, low, medium, high
    details: str = ""


@dataclass
class ModuleResult:
    """Result returned by an individual OSINT module."""

    module: str
    target: str
    status: str = "ok"  # ok, partial, error, skipped
    summary: str = ""
    data: dict[str, Any] = field(default_factory=dict)
    findings: list[Finding] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)
    duration_ms: int = 0


@dataclass
class ReconReport:
    """Aggregated report across all executed OSINT modules."""

    target: str
    target_type: str
    generated_at: str = field(
        default_factory=lambda: datetime.now(timezone.utc).isoformat(timespec="seconds")
    )
    results: list[ModuleResult] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)
