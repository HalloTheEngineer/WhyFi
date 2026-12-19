"""Data models for opt-in connection attempts; intentionally no credential fields."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from whyfi.models import NetworkSnapshot, utc_now

ATTEMPT_STATUSES = {
    "SUCCESS",
    "LOCAL_INCOMPATIBLE",
    "AUTH_REJECTED",
    "TIMEOUT",
    "AMBIGUOUS",
    "CANCELLED",
    "UNSUPPORTED",
}
ATTEMPT_STAGES = {
    "PREFLIGHT",
    "ASSOCIATION",
    "AUTHENTICATION",
    "DHCP",
    "IP_READY",
    "UNKNOWN",
}
RESULT_STATUSES = {"CONNECTED", "FAILED", "CANCELLED", "UNSUPPORTED", "UNKNOWN"}


@dataclass
class WiFiProfile:
    name: str
    platform: str
    profile_id: str = ""
    ssid: str | None = None
    interface: str | None = None
    security: str = ""
    eap: str = ""
    phase2_auth: str = ""
    match_basis: str = ""
    details: dict[str, Any] = field(default_factory=dict)

    def identity(self) -> tuple[str, str, str, str]:
        return (self.platform, self.profile_id, self.name, self.interface or "")

    def to_dict(self) -> dict[str, Any]:
        return {
            "profile_id": self.profile_id,
            "profile_name": self.name,
            "ssid": self.ssid,
            "platform": self.platform,
            "interface": self.interface,
            "security": self.security,
            "eap": self.eap,
            "phase2_auth": self.phase2_auth,
            "match_basis": self.match_basis,
            "details": self.details,
        }


@dataclass
class ProfileInventory:
    platform: str
    profiles: list[WiFiProfile] = field(default_factory=list)
    current: WiFiProfile | None = None
    warnings: list[str] = field(default_factory=list)


@dataclass
class ConnectionPlan:
    requested_ssid: str
    platform: str
    current: WiFiProfile | None
    candidates: list[WiFiProfile]
    warnings: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "ssid": self.requested_ssid,
            "platform": self.platform,
            "current_profile": self.current.to_dict() if self.current else None,
            "candidates": [profile.to_dict() for profile in self.candidates],
            "warnings": self.warnings,
        }


@dataclass
class AttemptResult:
    profile: WiFiProfile
    status: str
    stage: str
    summary: str
    details: dict[str, Any] = field(default_factory=dict)
    duration_ms: float | None = None

    def __post_init__(self) -> None:
        self.status = self.status.upper()
        self.stage = self.stage.upper()
        if self.status not in ATTEMPT_STATUSES:
            raise ValueError(f"Invalid attempt status: {self.status}")
        if self.stage not in ATTEMPT_STAGES:
            raise ValueError(f"Invalid attempt stage: {self.stage}")

    @property
    def continue_allowed(self) -> bool:
        return self.status == "LOCAL_INCOMPATIBLE" and self.stage == "PREFLIGHT"

    def to_dict(self) -> dict[str, Any]:
        return {
            "profile": self.profile.to_dict(),
            "status": self.status,
            "stage": self.stage,
            "summary": self.summary,
            "details": self.details,
            "duration_ms": self.duration_ms,
        }


@dataclass
class ConnectionResult:
    plan: ConnectionPlan
    status: str
    stage: str
    summary: str
    attempts: list[AttemptResult] = field(default_factory=list)
    selected_profile: WiFiProfile | None = None
    snapshot: NetworkSnapshot | None = None
    warnings: list[str] = field(default_factory=list)
    connection_touched: bool = False
    restoration: AttemptResult | None = None
    restore_declined: bool = False
    generated_at: str = field(default_factory=utc_now)
    schema_version: str = "1.0"

    def __post_init__(self) -> None:
        self.status = self.status.upper()
        self.stage = self.stage.upper()
        if self.status not in RESULT_STATUSES:
            raise ValueError(f"Invalid connection result status: {self.status}")
        if self.stage not in ATTEMPT_STAGES:
            raise ValueError(f"Invalid connection result stage: {self.stage}")

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "generated_at": self.generated_at,
            "status": self.status,
            "stage": self.stage,
            "summary": self.summary,
            "connection_touched": self.connection_touched,
            "plan": self.plan.to_dict(),
            "attempts": [attempt.to_dict() for attempt in self.attempts],
            "selected_profile": (
                self.selected_profile.to_dict() if self.selected_profile else None
            ),
            "snapshot": self.snapshot.to_dict() if self.snapshot else None,
            "warnings": self.warnings,
            "restoration": self.restoration.to_dict() if self.restoration else None,
            "restore_declined": self.restore_declined,
        }
