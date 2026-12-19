"""Saved-profile-only connection attempts through Windows WLAN."""

from __future__ import annotations

from dataclasses import replace
import re
from typing import Callable

from whyfi.collectors.base import command_error, normalize_key
from whyfi.collectors.windows import parse_netsh_interfaces, parse_netsh_profile
from whyfi.command import CommandResult, run_command
from whyfi.connection.base import ConnectionAdapter, missing_executable
from whyfi.connection.models import AttemptResult, ProfileInventory, WiFiProfile

PROFILE_ROW = re.compile(
    r"^(All User Profile|Per User Profile|Group Policy Profile) *: *(.+?) *$",
    re.IGNORECASE,
)
AUTH_FAILURE_MARKERS = (
    "authentication",
    "credential",
    "password",
    "access denied",
    "not authorized",
    "unauthorized",
)
LOCAL_FAILURE_MARKERS = (
    "no profile",
    "profile not found",
    "no interface",
    "interface not found",
    "interface was not found",
    "interface is disabled",
    "invalid interface",
    "no wireless interface",
    "wireless auto config service is not running",
)


def parse_windows_profiles(text: str) -> list[dict[str, str]]:
    profiles: list[dict[str, str]] = []
    interface = ""
    for line in text.splitlines():
        stripped = line.strip()
        lowered = stripped.lower()
        if lowered.startswith("profiles on interface ") and stripped.endswith(":"):
            interface = stripped[len("profiles on interface ") : -1].strip()
            continue
        match = PROFILE_ROW.match(stripped)
        if match:
            profiles.append(
                {
                    "name": match.group(2).strip(),
                    "interface": interface,
                    "profile_type": match.group(1).lower().replace(" ", "_"),
                }
            )
    return profiles


def parse_profile_ssid(text: str) -> str | None:
    for line in text.splitlines():
        if ":" not in line:
            continue
        key, value = line.split(":", 1)
        if normalize_key(key) in {"ssid", "ssid_name"} and value.strip():
            return value.strip()
    return None


class WindowsConnectionAdapter(ConnectionAdapter):
    platform = "windows"

    def __init__(
        self,
        timeout: float = 45.0,
        query_timeout: float = 10.0,
        runner: Callable[..., CommandResult] = run_command,
    ) -> None:
        self.timeout = timeout
        self.query_timeout = query_timeout
        self.runner = runner

    def _query(self, args: list[str], timeout: float | None = None) -> CommandResult:
        return self.runner(args, timeout=timeout or self.query_timeout)

    def inventory(self) -> ProfileInventory:
        warnings: list[str] = []
        current: WiFiProfile | None = None
        interfaces_result = self._query(["netsh", "wlan", "show", "interfaces"])
        interfaces = (
            parse_netsh_interfaces(interfaces_result.stdout)
            if interfaces_result.ok
            else []
        )
        if not interfaces_result.ok:
            warnings.append(f"netsh interfaces: {command_error(interfaces_result)}")
        selected = next(
            (
                item
                for item in interfaces
                if item.get("state", "").lower() == "connected"
            ),
            None,
        )
        if selected:
            current = WiFiProfile(
                name=selected.get("ssid") or selected.get("name") or "",
                ssid=selected.get("ssid") or None,
                platform=self.platform,
                interface=selected.get("name"),
                security=selected.get("authentication", ""),
                details={"description": selected.get("description", "")},
            )

        listed = self._query(["netsh", "wlan", "show", "profiles"])
        if not listed.ok:
            warnings.append(f"netsh profiles: {command_error(listed)}")
            return ProfileInventory(
                platform=self.platform,
                current=current,
                warnings=warnings,
            )

        profiles: list[WiFiProfile] = []
        for row in parse_windows_profiles(listed.stdout):
            args = ["netsh", "wlan", "show", "profiles", f"name={row['name']}"]
            if row["interface"]:
                args.append(f"interface={row['interface']}")
            detailed = self._query(args)
            if not detailed.ok:
                warnings.append(
                    f"netsh profile {row['name']}: {command_error(detailed)}"
                )
                profiles.append(
                    WiFiProfile(
                        name=row["name"],
                        platform=self.platform,
                        interface=row["interface"] or None,
                        details={
                            "profile_type": row["profile_type"],
                            "query_error": command_error(detailed),
                        },
                    )
                )
                continue
            values = parse_netsh_profile(detailed.stdout)
            phase2 = next(
                (
                    value
                    for key, value in values.items()
                    if "phase2" in key or "inner_authentication" in key
                ),
                "",
            )
            profiles.append(
                WiFiProfile(
                    name=row["name"],
                    ssid=parse_profile_ssid(detailed.stdout),
                    platform=self.platform,
                    interface=row["interface"] or None,
                    security=values.get("authentication", ""),
                    eap=values.get("eap_type", ""),
                    phase2_auth=phase2,
                    details={
                        "profile_type": row["profile_type"],
                        "settings": values,
                    },
                )
            )

        if current:
            existing = next(
                (
                    profile
                    for profile in profiles
                    if profile.name == current.name
                    and (
                        not current.interface or profile.interface == current.interface
                    )
                ),
                None,
            )
            if existing:
                current = replace(existing, interface=current.interface)
        return ProfileInventory(
            platform=self.platform,
            profiles=profiles,
            current=current,
            warnings=warnings,
        )

    def connect(self, profile: WiFiProfile) -> AttemptResult:
        if not profile.name:
            return AttemptResult(
                profile=profile,
                status="LOCAL_INCOMPATIBLE",
                stage="PREFLIGHT",
                summary="The existing Windows profile has no name",
            )
        args = ["netsh", "wlan", "connect", f"name={profile.name}"]
        if profile.interface:
            args.append(f"interface={profile.interface}")
        result = self._query(args, timeout=self.timeout)
        if result.timed_out:
            return AttemptResult(
                profile=profile,
                status="TIMEOUT",
                stage="UNKNOWN",
                summary="Windows WLAN activation timed out; stopping safely",
                duration_ms=result.duration_ms,
            )
        if result.returncode == 0 and not result.error:
            return AttemptResult(
                profile=profile,
                status="SUCCESS",
                stage="DHCP",
                summary="Windows reported activation success using the saved profile; verifying local configuration",
                duration_ms=result.duration_ms,
            )
        if missing_executable(result):
            return AttemptResult(
                profile=profile,
                status="UNSUPPORTED",
                stage="PREFLIGHT",
                summary="netsh is unavailable",
                duration_ms=result.duration_ms,
            )
        output = f"{result.stdout} {result.stderr}".lower()
        if any(marker in output for marker in AUTH_FAILURE_MARKERS):
            return AttemptResult(
                profile=profile,
                status="AUTH_REJECTED",
                stage="AUTHENTICATION",
                summary="Windows reported an authentication or authorization failure; no further profile will be tried",
                details={"returncode": result.returncode},
                duration_ms=result.duration_ms,
            )
        if any(marker in output for marker in LOCAL_FAILURE_MARKERS):
            return AttemptResult(
                profile=profile,
                status="LOCAL_INCOMPATIBLE",
                stage="PREFLIGHT",
                summary="Windows reported a local profile or interface incompatibility",
                details={"returncode": result.returncode},
                duration_ms=result.duration_ms,
            )
        return AttemptResult(
            profile=profile,
            status="AMBIGUOUS",
            stage="UNKNOWN",
            summary="Windows activation failed for an unclear reason; no further profile will be tried",
            details={"returncode": result.returncode},
            duration_ms=result.duration_ms,
        )
