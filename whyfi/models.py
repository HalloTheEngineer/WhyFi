"""Shared data models for snapshots, checks, findings, and reports."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any

SCHEMA_VERSION = "1.0"
STATUSES = {"PASS", "FAIL", "WARN", "SKIPPED", "INFO", "UNKNOWN"}
CONFIDENCE_LEVELS = {"low", "medium", "high"}
FINDING_STATUSES = {"observed", "inferred", "unknown"}


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


@dataclass
class CheckResult:
    check_id: str
    title: str
    status: str
    summary: str
    details: dict[str, Any] = field(default_factory=dict)
    duration_ms: float | None = None

    def __post_init__(self) -> None:
        self.status = self.status.upper()
        if self.status not in STATUSES:
            raise ValueError(f"Invalid check status: {self.status}")

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.check_id,
            "title": self.title,
            "status": self.status,
            "summary": self.summary,
            "details": self.details,
            "duration_ms": self.duration_ms,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "CheckResult":
        return cls(
            check_id=str(data["id"]),
            title=str(data.get("title", data["id"])),
            status=str(data["status"]),
            summary=str(data.get("summary", "")),
            details=dict(data.get("details") or {}),
            duration_ms=data.get("duration_ms"),
        )


@dataclass
class Finding:
    finding_id: str
    title: str
    status: str
    confidence: str
    summary: str
    possible_causes: list[str] = field(default_factory=list)
    evidence: list[str] = field(default_factory=list)
    next_check: str = ""

    def __post_init__(self) -> None:
        self.status = self.status.lower()
        self.confidence = self.confidence.lower()
        if self.status not in FINDING_STATUSES:
            raise ValueError(f"Invalid finding status: {self.status}")
        if self.confidence not in CONFIDENCE_LEVELS:
            raise ValueError(f"Invalid confidence: {self.confidence}")

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.finding_id,
            "title": self.title,
            "status": self.status,
            "confidence": self.confidence,
            "summary": self.summary,
            "possible_causes": self.possible_causes,
            "evidence": self.evidence,
            "next_check": self.next_check,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "Finding":
        return cls(
            finding_id=str(data["id"]),
            title=str(data.get("title", data["id"])),
            status=str(data["status"]),
            confidence=str(data["confidence"]),
            summary=str(data.get("summary", "")),
            possible_causes=list(data.get("possible_causes") or []),
            evidence=list(data.get("evidence") or []),
            next_check=str(data.get("next_check", "")),
        )


@dataclass
class NetworkSnapshot:
    system: dict[str, Any] = field(default_factory=dict)
    wifi: dict[str, Any] = field(default_factory=dict)
    ip: dict[str, Any] = field(default_factory=dict)
    dns: dict[str, Any] = field(default_factory=dict)
    routes: list[Any] = field(default_factory=list)
    proxy: dict[str, Any] = field(default_factory=dict)
    collection_errors: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "system": self.system,
            "wifi": self.wifi,
            "ip": self.ip,
            "dns": self.dns,
            "routes": self.routes,
            "proxy": self.proxy,
            "collection_errors": self.collection_errors,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "NetworkSnapshot":
        return cls(
            system=dict(data.get("system") or {}),
            wifi=dict(data.get("wifi") or {}),
            ip=dict(data.get("ip") or {}),
            dns=dict(data.get("dns") or {}),
            routes=list(data.get("routes") or []),
            proxy=dict(data.get("proxy") or {}),
            collection_errors=list(data.get("collection_errors") or []),
        )


@dataclass
class Report:
    label: str
    target: str
    controls: list[str]
    snapshot: NetworkSnapshot
    checks: list[CheckResult]
    findings: list[Finding]
    generated_at: str = field(default_factory=utc_now)
    baseline_comparison: dict[str, Any] = field(default_factory=dict)
    options: dict[str, Any] = field(default_factory=dict)
    schema_version: str = SCHEMA_VERSION

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "generated_at": self.generated_at,
            "label": self.label,
            "target": self.target,
            "controls": self.controls,
            "options": self.options,
            "snapshot": self.snapshot.to_dict(),
            "checks": [check.to_dict() for check in self.checks],
            "findings": [finding.to_dict() for finding in self.findings],
            "baseline_comparison": self.baseline_comparison,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "Report":
        return cls(
            schema_version=str(data.get("schema_version", SCHEMA_VERSION)),
            generated_at=str(data.get("generated_at", "")),
            label=str(data.get("label", "imported")),
            target=str(data.get("target", "")),
            controls=list(data.get("controls") or []),
            options=dict(data.get("options") or {}),
            snapshot=NetworkSnapshot.from_dict(data.get("snapshot") or {}),
            checks=[CheckResult.from_dict(item) for item in data.get("checks") or []],
            findings=[Finding.from_dict(item) for item in data.get("findings") or []],
            baseline_comparison=dict(data.get("baseline_comparison") or {}),
        )
