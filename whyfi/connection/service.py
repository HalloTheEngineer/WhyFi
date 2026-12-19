"""Confirmation and attempt orchestration for existing Wi-Fi profiles."""

from __future__ import annotations

from dataclasses import replace
from typing import Callable

from whyfi.connection.base import ConnectionAdapter
from whyfi.connection.models import (
    AttemptResult,
    ConnectionPlan,
    ConnectionResult,
    WiFiProfile,
)
from whyfi.models import NetworkSnapshot

ConfirmCallback = Callable[[str], bool]
SnapshotProvider = Callable[[], NetworkSnapshot]


def assess_snapshot(snapshot: NetworkSnapshot) -> tuple[str, list[str]]:
    """Assess local readiness only; internet reachability needs active probes."""
    warnings: list[str] = []
    addresses = snapshot.ip.get("addresses") or []
    if addresses:
        if not snapshot.ip.get("gateways"):
            warnings.append(
                "An IP address is present, but no default gateway was collected"
            )
        if not snapshot.dns.get("servers"):
            warnings.append(
                "An IP address is present, but no DNS servers were collected"
            )
        return "IP_READY", warnings
    state = str(snapshot.wifi.get("state", "")).lower()
    if state in {"connected", "active", "activated"} or snapshot.wifi.get("bssid"):
        return "DHCP", ["Wi-Fi is linked, but no IP address was collected"]
    return "AUTHENTICATION", ["No IP address or confirmed Wi-Fi link was collected"]


class ConnectionService:
    def __init__(
        self,
        adapter: ConnectionAdapter,
        snapshot_provider: SnapshotProvider | None = None,
    ) -> None:
        self.adapter = adapter
        self.snapshot_provider = snapshot_provider

    def build_plan(
        self, ssid: str, profile_filter: str | None = None
    ) -> ConnectionPlan:
        requested = ssid.strip()
        if not requested:
            raise ValueError("SSID cannot be empty")
        inventory = self.adapter.inventory()
        warnings = list(inventory.warnings)
        candidates: list[WiFiProfile] = []
        seen: set[tuple[str, str, str, str]] = set()
        for original in inventory.profiles:
            if profile_filter and profile_filter not in {
                original.name,
                original.profile_id,
            }:
                continue
            if original.ssid == requested:
                match_basis = "ssid"
            elif original.ssid is None and original.name == requested:
                match_basis = "profile-name"
                warnings.append(
                    f"Profile {original.name!r} matched by name because its SSID could not be read; verify it before connecting"
                )
            else:
                continue
            profile = replace(original, match_basis=match_basis)
            identity = profile.identity()
            if identity not in seen:
                candidates.append(profile)
                seen.add(identity)
        current_identity = inventory.current.identity() if inventory.current else None
        candidates.sort(
            key=lambda profile: (
                profile.match_basis != "ssid",
                profile.identity() != current_identity,
                profile.name.lower(),
                profile.profile_id,
                profile.interface or "",
            )
        )
        return ConnectionPlan(
            requested_ssid=requested,
            platform=inventory.platform,
            current=inventory.current,
            candidates=candidates,
            warnings=list(dict.fromkeys(warnings)),
        )

    def execute(
        self,
        plan: ConnectionPlan,
        max_attempts: int = 1,
        confirm: ConfirmCallback = lambda prompt: False,
    ) -> ConnectionResult:
        if isinstance(max_attempts, bool) or not isinstance(max_attempts, int):
            raise ValueError("max_attempts must be an integer")
        if not 1 <= max_attempts <= 3:
            raise ValueError("max_attempts must be between 1 and 3")
        result = ConnectionResult(
            plan=plan,
            status="FAILED",
            stage="PREFLIGHT",
            summary="No connection attempt succeeded",
            warnings=list(plan.warnings),
        )
        if not plan.candidates:
            result.status = "UNSUPPORTED"
            result.summary = (
                "No compatible existing profile was found; no connection was attempted"
            )
            return result

        for profile in plan.candidates[:max_attempts]:
            preflight = self.adapter.preflight(profile)
            if preflight is not None:
                result.attempts.append(preflight)
                if preflight.continue_allowed:
                    continue
                return self._failed_result(result, preflight)

            prompt = (
                f"Attempt existing profile {profile.name!r} "
                f"(SSID: {profile.ssid or 'unverified'}, method: "
                f"{profile.eap or profile.security or 'unknown'})? [y/N] "
            )
            if not confirm(prompt):
                result.attempts.append(
                    AttemptResult(
                        profile=profile,
                        status="CANCELLED",
                        stage="PREFLIGHT",
                        summary="Attempt cancelled before changing connection state",
                    )
                )
                result.status = "CANCELLED"
                result.summary = "Connection attempt cancelled by the user"
                return result

            result.connection_touched = True
            attempt = self.adapter.connect(profile)
            result.attempts.append(attempt)
            if attempt.status != "SUCCESS":
                if attempt.continue_allowed:
                    continue
                return self._failed_result(result, attempt)

            result.selected_profile = profile
            if self.snapshot_provider is None:
                result.status = "UNKNOWN"
                result.stage = "UNKNOWN"
                result.summary = "The profile reported success, but no snapshot provider was available for verification"
                return result
            try:
                result.snapshot = self.snapshot_provider()
            except Exception as error:
                result.status = "UNKNOWN"
                result.stage = "UNKNOWN"
                result.summary = f"The profile reported success, but verification failed: {type(error).__name__}"
                result.warnings.append(str(error))
                return result

            stage, warnings = assess_snapshot(result.snapshot)
            attempt.stage = stage
            result.stage = stage
            result.warnings.extend(warnings)
            result.warnings.extend(result.snapshot.collection_errors)
            if stage == "IP_READY":
                result.status = "CONNECTED"
                result.summary = "An existing profile connected and an IP address was collected; run domain probes to assess internet access"
            else:
                result.status = "FAILED"
                result.summary = (
                    f"The profile reported success, but local setup stopped at {stage}"
                )
            return result

        result.summary = (
            "The confirmed attempt limit was reached without a verified connection"
        )
        return result

    def _failed_result(
        self, result: ConnectionResult, attempt: AttemptResult
    ) -> ConnectionResult:
        result.stage = attempt.stage
        result.summary = attempt.summary
        if attempt.status == "CANCELLED":
            result.status = "CANCELLED"
        elif attempt.status == "UNSUPPORTED":
            result.status = "UNSUPPORTED"
        elif attempt.status in {"TIMEOUT", "AMBIGUOUS"}:
            result.status = "UNKNOWN" if attempt.status == "AMBIGUOUS" else "FAILED"
        else:
            result.status = "FAILED"
        return result

    def restore_previous(
        self,
        plan: ConnectionPlan,
        result: ConnectionResult,
        confirm: ConfirmCallback,
    ) -> AttemptResult | None:
        previous = plan.current
        if not previous or not result.connection_touched:
            return None
        if (
            result.selected_profile
            and previous.identity() == result.selected_profile.identity()
        ):
            return None
        prompt = f"Restore previous connection {previous.name!r}? [y/N] "
        if not confirm(prompt):
            result.restore_declined = True
            return None
        restoration = self.adapter.connect(previous)
        result.restoration = restoration
        return restoration
