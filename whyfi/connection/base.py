"""Interface for platform-specific existing-profile connection adapters."""

from __future__ import annotations

from abc import ABC, abstractmethod

from whyfi.command import CommandResult
from whyfi.connection.models import AttemptResult, ProfileInventory, WiFiProfile


def missing_executable(result: CommandResult) -> bool:
    if result.returncode is not None or not result.error:
        return False
    lowered = result.error.lower()
    return any(
        marker in lowered
        for marker in ("no such file", "cannot find", "not recognized", "winerror 2")
    )


class ConnectionAdapter(ABC):
    platform = "unknown"

    @abstractmethod
    def inventory(self) -> ProfileInventory:
        """Read existing profiles without changing connection state."""

    def preflight(self, profile: WiFiProfile) -> AttemptResult | None:
        """Read-only check; return a local incompatibility or None to proceed."""
        return None

    @abstractmethod
    def connect(self, profile: WiFiProfile) -> AttemptResult:
        """Attempt an existing profile after explicit user confirmation."""


class UnsupportedConnectionAdapter(ConnectionAdapter):
    def __init__(self, platform: str) -> None:
        self.platform = platform or "unknown"

    def inventory(self) -> ProfileInventory:
        return ProfileInventory(
            platform=self.platform,
            warnings=[f"Connection attempts are not supported on {self.platform}"],
        )

    def connect(self, profile: WiFiProfile) -> AttemptResult:
        return AttemptResult(
            profile=profile,
            status="UNSUPPORTED",
            stage="PREFLIGHT",
            summary=f"Connection attempts are not supported on {self.platform}",
        )
