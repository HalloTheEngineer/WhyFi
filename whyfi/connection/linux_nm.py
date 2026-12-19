"""Existing-profile connection attempts through NetworkManager."""

from __future__ import annotations

from dataclasses import replace
from typing import Callable

from whyfi.collectors.base import command_error, nmcli_fields, nmcli_value
from whyfi.command import CommandResult, run_command, run_interactive
from whyfi.connection.base import ConnectionAdapter, missing_executable
from whyfi.connection.models import AttemptResult, ProfileInventory, WiFiProfile

PROFILE_FIELDS = (
    "connection.id,connection.uuid,connection.type,802-11-wireless.ssid,"
    "802-11-wireless-security.key-mgmt,802-1x.eap,802-1x.phase2-auth,"
    "802-1x.ca-cert,802-1x.domain-suffix-match"
)


def is_wifi_type(value: str) -> bool:
    lowered = value.lower()
    return "802-11-wireless" in lowered or "wifi" in lowered or "wireless" in lowered


def parse_connection_rows(text: str, active: bool = False) -> list[dict[str, str]]:
    rows: list[dict[str, str]] = []
    for line in text.splitlines():
        fields = nmcli_fields(line)
        minimum = 4 if active else 3
        if len(fields) < minimum:
            continue
        row = {
            "name": fields[0],
            "profile_id": fields[1],
            "type": fields[2],
        }
        if active:
            row["interface"] = fields[3]
        rows.append(row)
    return rows


def parse_profile_details(text: str) -> dict[str, str]:
    return dict(nmcli_value(line) for line in text.splitlines() if ":" in line)


class LinuxConnectionAdapter(ConnectionAdapter):
    platform = "linux"

    def __init__(
        self,
        timeout: float = 45.0,
        query_timeout: float = 10.0,
        runner: Callable[..., CommandResult] = run_command,
        interactive_runner: Callable[..., CommandResult] = run_interactive,
    ) -> None:
        self.timeout = timeout
        self.query_timeout = query_timeout
        self.runner = runner
        self.interactive_runner = interactive_runner

    def _query(self, args: list[str]) -> CommandResult:
        return self.runner(args, timeout=self.query_timeout)

    def inventory(self) -> ProfileInventory:
        warnings: list[str] = []
        listed = self._query(["nmcli", "-t", "-f", "NAME,UUID,TYPE", "con", "show"])
        if not listed.ok:
            warnings.append(f"nmcli profile list: {command_error(listed)}")
            return ProfileInventory(platform=self.platform, warnings=warnings)

        profiles: list[WiFiProfile] = []
        for row in parse_connection_rows(listed.stdout):
            if not is_wifi_type(row["type"]):
                continue
            profile_id = row["profile_id"]
            detailed = self._query(
                ["nmcli", "-t", "-f", PROFILE_FIELDS, "con", "show", profile_id]
            )
            if not detailed.ok:
                warnings.append(
                    f"nmcli profile {profile_id}: {command_error(detailed)}"
                )
                profiles.append(
                    WiFiProfile(
                        name=row["name"],
                        profile_id=profile_id,
                        platform=self.platform,
                        details={"query_error": command_error(detailed)},
                    )
                )
                continue
            values = parse_profile_details(detailed.stdout)
            profiles.append(
                WiFiProfile(
                    name=values.get("connection.id", row["name"]),
                    profile_id=values.get("connection.uuid", profile_id),
                    ssid=values.get("802-11-wireless.ssid") or None,
                    platform=self.platform,
                    security=values.get("802-11-wireless-security.key-mgmt", ""),
                    eap=values.get("802-1x.eap", ""),
                    phase2_auth=values.get("802-1x.phase2-auth", ""),
                    details={
                        "connection_type": values.get("connection.type", row["type"]),
                        "ca_cert": values.get("802-1x.ca-cert", ""),
                        "domain_suffix_match": values.get(
                            "802-1x.domain-suffix-match", ""
                        ),
                    },
                )
            )

        current: WiFiProfile | None = None
        active = self._query(
            ["nmcli", "-t", "-f", "NAME,UUID,TYPE,DEVICE", "con", "show", "--active"]
        )
        if not active.ok:
            warnings.append(f"nmcli active profiles: {command_error(active)}")
        else:
            for row in parse_connection_rows(active.stdout, active=True):
                if not is_wifi_type(row["type"]):
                    continue
                existing = next(
                    (
                        profile
                        for profile in profiles
                        if profile.profile_id == row["profile_id"]
                    ),
                    None,
                )
                if existing:
                    current = replace(existing, interface=row.get("interface"))
                else:
                    current = WiFiProfile(
                        name=row["name"],
                        profile_id=row["profile_id"],
                        platform=self.platform,
                        interface=row.get("interface"),
                    )
                break
        return ProfileInventory(
            platform=self.platform,
            profiles=profiles,
            current=current,
            warnings=warnings,
        )

    def preflight(self, profile: WiFiProfile) -> AttemptResult | None:
        if not profile.profile_id:
            return AttemptResult(
                profile=profile,
                status="LOCAL_INCOMPATIBLE",
                stage="PREFLIGHT",
                summary="The existing profile has no NetworkManager UUID",
            )
        existing = self._query(
            ["nmcli", "-t", "-f", "connection.uuid", "con", "show", profile.profile_id]
        )
        if not existing.ok:
            if missing_executable(existing):
                return AttemptResult(
                    profile=profile,
                    status="UNSUPPORTED",
                    stage="PREFLIGHT",
                    summary="nmcli is unavailable",
                )
            output = (existing.stdout + " " + existing.stderr).lower()
            if any(
                marker in output
                for marker in (
                    "unknown connection",
                    "no connection",
                    "not found",
                    "does not exist",
                )
            ):
                return AttemptResult(
                    profile=profile,
                    status="LOCAL_INCOMPATIBLE",
                    stage="PREFLIGHT",
                    summary="The existing profile disappeared before the attempt",
                )
            return AttemptResult(
                profile=profile,
                status="AMBIGUOUS",
                stage="PREFLIGHT",
                summary="The existing profile could not be verified; stopping safely",
            )

        devices = self._query(
            ["nmcli", "-t", "-f", "DEVICE,TYPE,STATE", "dev", "status"]
        )
        if not devices.ok:
            if missing_executable(devices):
                return AttemptResult(
                    profile=profile,
                    status="UNSUPPORTED",
                    stage="PREFLIGHT",
                    summary="nmcli is unavailable",
                )
            return AttemptResult(
                profile=profile,
                status="AMBIGUOUS",
                stage="PREFLIGHT",
                summary="Wi-Fi device state could not be verified; stopping safely",
            )
        wifi_devices = [
            fields
            for fields in (nmcli_fields(line) for line in devices.stdout.splitlines())
            if len(fields) >= 3 and is_wifi_type(fields[1])
        ]
        if not wifi_devices:
            return AttemptResult(
                profile=profile,
                status="LOCAL_INCOMPATIBLE",
                stage="PREFLIGHT",
                summary="No Wi-Fi device is available for this profile",
            )
        if any(
            fields[2].lower() in {"unavailable", "unmanaged", "failed"}
            for fields in wifi_devices
        ):
            return AttemptResult(
                profile=profile,
                status="LOCAL_INCOMPATIBLE",
                stage="PREFLIGHT",
                summary="The available Wi-Fi device is unavailable, unmanaged, or failed",
            )
        return None

    def connect(self, profile: WiFiProfile) -> AttemptResult:
        if not profile.profile_id:
            return AttemptResult(
                profile=profile,
                status="LOCAL_INCOMPATIBLE",
                stage="PREFLIGHT",
                summary="The existing profile has no NetworkManager UUID",
            )
        result = self.interactive_runner(
            ["nmcli", "--ask", "con", "up", "uuid", profile.profile_id],
            timeout=self.timeout,
        )
        if result.timed_out:
            return AttemptResult(
                profile=profile,
                status="TIMEOUT",
                stage="UNKNOWN",
                summary="NetworkManager activation timed out; stopping safely",
                duration_ms=result.duration_ms,
            )
        if result.returncode == 0 and not result.error:
            return AttemptResult(
                profile=profile,
                status="SUCCESS",
                stage="DHCP",
                summary="NetworkManager reported activation success; verifying local configuration",
                duration_ms=result.duration_ms,
            )
        if missing_executable(result):
            return AttemptResult(
                profile=profile,
                status="UNSUPPORTED",
                stage="PREFLIGHT",
                summary="nmcli is unavailable",
                duration_ms=result.duration_ms,
            )
        return AttemptResult(
            profile=profile,
            status="AMBIGUOUS",
            stage="UNKNOWN",
            summary="NetworkManager activation failed; the failure stage is unknown, so no further profile will be tried",
            details={"returncode": result.returncode},
            duration_ms=result.duration_ms,
        )
