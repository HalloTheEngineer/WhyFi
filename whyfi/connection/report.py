"""Terminal and sanitized file reports for connection attempts."""

from __future__ import annotations

from datetime import datetime
import json
from pathlib import Path
import re
from typing import Any

from whyfi.connection.models import ConnectionPlan, ConnectionResult, WiFiProfile
from whyfi.redact import redact_data


def _profile_line(profile: WiFiProfile, index: int | None = None) -> str:
    prefix = f"{index}. " if index is not None else ""
    method = profile.eap or profile.security or "unknown"
    return (
        f"{prefix}{profile.name} "
        f"[match: {profile.match_basis or 'current'}; method: {method}; "
        f"SSID: {profile.ssid or 'unverified'}; interface: {profile.interface or 'unknown'}]"
    )


def render_connection_plan(
    plan: ConnectionPlan,
    target: str,
    controls: list[str] | tuple[str, ...],
    max_attempts: int,
) -> str:
    lines = [
        "WhyFi connection plan (existing profiles only)",
        f"Requested SSID: {plan.requested_ssid}",
        f"Platform: {plan.platform}",
        f"Current connection: {_profile_line(plan.current) if plan.current else 'none collected'}",
        f"Diagnostic target: {target}",
        f"Diagnostic controls: {', '.join(controls) or 'none'}",
        f"Maximum attempts: {max_attempts} (hard cap: 3)",
        "",
        "Candidate profiles:",
    ]
    if not plan.candidates:
        lines.append("  No compatible existing profiles found")
    for index, profile in enumerate(plan.candidates, start=1):
        lines.append(f"  {_profile_line(profile, index)}")
        lines.append(f"     Profile ID: {profile.profile_id or 'not exposed'}")
        if profile.phase2_auth:
            lines.append(f"     Phase 2: {profile.phase2_auth}")
        ca_cert = profile.details.get("ca_cert")
        if ca_cert:
            lines.append(f"     CA certificate: {ca_cert}")
        domain = profile.details.get("domain_suffix_match")
        if domain:
            lines.append(f"     Domain suffix: {domain}")
    if plan.warnings:
        lines.extend(["", "Warnings:"])
        lines.extend(f"  - {warning}" for warning in plan.warnings)
    lines.extend(
        [
            "",
            "No connection will be attempted without --apply and per-attempt confirmation.",
            "Authentication rejection, timeout, or ambiguous failure stops the sequence.",
        ]
    )
    return chr(10).join(lines)


def render_connection_result(result: ConnectionResult) -> str:
    lines = [
        "",
        "WhyFi connection result",
        f"Status: {result.status}",
        f"Furthest stage: {result.stage}",
        f"Summary: {result.summary}",
        "",
        "| Profile | Status | Stage | Summary |",
        "|---|---|---|---|",
    ]
    for attempt in result.attempts:
        summary = attempt.summary.replace("|", "&#124;")
        lines.append(
            f"| {attempt.profile.name} | {attempt.status} | {attempt.stage} | {summary} |"
        )
    if not result.attempts:
        lines.append("| No attempt made | — | — | — |")
    if result.warnings:
        lines.extend(["", "Warnings:"])
        lines.extend(f"- {warning}" for warning in result.warnings)
    if result.restoration:
        lines.extend(
            [
                "",
                f"Previous connection restoration: {result.restoration.status} "
                f"({result.restoration.summary})",
            ]
        )
    elif result.restore_declined:
        lines.append("Previous connection restoration was declined")
    return chr(10).join(lines)


def _connection_identifiers(result: ConnectionResult) -> list[str]:
    profiles = [
        result.plan.current,
        *result.plan.candidates,
        result.selected_profile,
    ]
    profiles.extend(attempt.profile for attempt in result.attempts)
    if result.restoration:
        profiles.append(result.restoration.profile)
    values: set[str] = set()
    for profile in profiles:
        if profile is None:
            continue
        for value in (
            profile.name,
            profile.profile_id,
            profile.ssid,
            profile.interface,
            profile.details.get("ca_cert"),
            profile.details.get("domain_suffix_match"),
        ):
            if isinstance(value, str) and value:
                values.add(value)
    if result.snapshot:
        for key in ("ssid", "bssid", "interface", "connection"):
            value = result.snapshot.wifi.get(key)
            if isinstance(value, str) and value:
                values.add(value)
    return sorted(values, key=len, reverse=True)


def _replace_identifiers(value: Any, identifiers: list[str]) -> Any:
    if isinstance(value, str):
        for identifier in identifiers:
            pattern = rf"(?<![A-Za-z0-9_]){re.escape(identifier)}(?![A-Za-z0-9_])"
            value = re.sub(pattern, "<redacted>", value)
        return value
    if isinstance(value, dict):
        return {
            key: _replace_identifiers(item, identifiers) for key, item in value.items()
        }
    if isinstance(value, list):
        return [_replace_identifiers(item, identifiers) for item in value]
    return value


def connection_data(
    result: ConnectionResult, include_sensitive: bool = False
) -> dict[str, Any]:
    data = result.to_dict()
    if not include_sensitive:
        data = _replace_identifiers(data, _connection_identifiers(result))
    return redact_data(data, include_sensitive=include_sensitive)


def _cell(value: Any) -> str:
    if value is None:
        return ""
    if not isinstance(value, str):
        value = json.dumps(value, ensure_ascii=False, sort_keys=True)
    return (
        value.replace("|", "&#124;").replace(chr(13), " ").replace(chr(10), " ")[:4000]
    )


def render_connection_markdown(
    result: ConnectionResult, include_sensitive: bool = False
) -> str:
    data = connection_data(result, include_sensitive=include_sensitive)
    lines = [
        "# WhyFi connection report",
        "",
        f"- **Generated:** {_cell(data['generated_at'])}",
        f"- **Status:** {_cell(data['status'])}",
        f"- **Furthest stage:** {_cell(data['stage'])}",
        f"- **Summary:** {_cell(data['summary'])}",
        f"- **Connection state changed:** {_cell(data['connection_touched'])}",
        "",
        "## Attempts",
        "",
        "| Profile | Status | Stage | Summary |",
        "|---|---|---|---|",
    ]
    for attempt in data["attempts"]:
        profile = attempt["profile"]
        lines.append(
            f"| {_cell(profile['profile_name'])} | {_cell(attempt['status'])} | "
            f"{_cell(attempt['stage'])} | {_cell(attempt['summary'])} |"
        )
    if not data["attempts"]:
        lines.append("| No attempt made | — | — | — |")
    lines.extend(
        [
            "",
            "## Candidate profiles",
            "",
            "| Profile | SSID | Match | Security/EAP | Interface |",
            "|---|---|---|---|---|",
        ]
    )
    for profile in data["plan"]["candidates"]:
        method = profile["eap"] or profile["security"] or "unknown"
        lines.append(
            f"| {_cell(profile['profile_name'])} | {_cell(profile['ssid'])} | "
            f"{_cell(profile['match_basis'])} | {_cell(method)} | "
            f"{_cell(profile['interface'])} |"
        )
    if data["warnings"]:
        lines.extend(["", "## Warnings", ""])
        lines.extend(f"- {_cell(warning)}" for warning in data["warnings"])
    if data["restoration"]:
        lines.extend(
            [
                "",
                "## Previous connection restoration",
                "",
                f"Status: {_cell(data['restoration']['status'])}",
                "",
                f"Summary: {_cell(data['restoration']['summary'])}",
            ]
        )
    elif data["restore_declined"]:
        lines.extend(["", "Previous connection restoration was declined."])
    lines.append("")
    return chr(10).join(lines)


def _slug(value: str) -> str:
    slug = re.sub(r"[^A-Za-z0-9._-]+", "-", value.strip()).strip("-.")
    return slug[:60] or "connection"


def write_connection_report(
    result: ConnectionResult,
    output_dir: str | Path,
    label: str,
    include_sensitive: bool = False,
) -> tuple[Path, Path]:
    try:
        timestamp = datetime.fromisoformat(result.generated_at).strftime(
            "%Y%m%dT%H%M%SZ"
        )
    except ValueError:
        timestamp = datetime.now().strftime("%Y%m%dT%H%M%SZ")
    base = Path(output_dir) / f"{timestamp}-{_slug(label)}-connection"
    directory = base
    suffix = 1
    while directory.exists():
        directory = Path(f"{base}-{suffix}")
        suffix += 1
    directory.mkdir(parents=True, exist_ok=False)
    json_path = directory / "connection.json"
    markdown_path = directory / "connection.md"
    data = connection_data(result, include_sensitive=include_sensitive)
    json_path.write_text(
        json.dumps(data, indent=2, ensure_ascii=False, sort_keys=True) + chr(10),
        encoding="utf-8",
    )
    markdown_path.write_text(
        render_connection_markdown(result, include_sensitive), encoding="utf-8"
    )
    return json_path, markdown_path
