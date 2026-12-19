"""Recursive redaction for reports and command output."""

from __future__ import annotations

import re
from typing import Any

SECRET_KEYS = {
    "password",
    "passwd",
    "pwd",
    "secret",
    "token",
    "api_key",
    "apikey",
    "private_key",
    "authorization",
    "proxy_authorization",
    "identity",
    "anonymous_identity",
    "username",
    "user",
    "cookie",
    "set_cookie",
}
IDENTIFYING_KEYS = {
    "ssid",
    "bssid",
    "mac",
    "mac_address",
    "physical_address",
    "guid",
    "host_name",
    "hostname",
    "device_name",
    "ca_cert",
    "connection",
    "profile_id",
    "profile_name",
    "uuid",
}
SECRET_PATTERN = re.compile(
    r"(?i)(\b(?:password|passwd|secret|token|api[_-]?key|authorization|identity|username|cookie|set-cookie)\b\s*[:=]\s*)([^\s,;]+)"
)
URL_CREDENTIAL_PATTERN = re.compile(r"(?i)(//)[^/@\s]+:[^/@\s]+@")
MAC_PATTERN = re.compile(
    r"(?i)(?<![0-9a-f])(?:[0-9a-f]{2}[:-]){5}[0-9a-f]{2}(?![0-9a-f])"
)
IPV4_PATTERN = re.compile(r"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?![\d.])")
IPV6_PATTERN = re.compile(
    r"(?<![0-9A-Fa-f:])(?:[0-9A-Fa-f]{0,4}:){2,7}[0-9A-Fa-f]{0,4}(?![0-9A-Fa-f:])"
)


def redact_text(value: str, include_sensitive: bool = False) -> str:
    """Always remove secrets; optionally retain network identifiers."""
    result = SECRET_PATTERN.sub(lambda match: match.group(1) + "<redacted>", value)
    result = URL_CREDENTIAL_PATTERN.sub(r"\1<redacted>@", result)
    if not include_sensitive:
        result = MAC_PATTERN.sub("<redacted-mac>", result)
        result = IPV4_PATTERN.sub("<redacted-ipv4>", result)
        result = IPV6_PATTERN.sub("<redacted-ipv6>", result)
    return result


def redact_data(
    value: Any, key: str | None = None, include_sensitive: bool = False
) -> Any:
    normalized_key = (key or "").lower().replace("-", "_")
    if normalized_key in {"id", "check_id", "finding_id", "target", "host"}:
        return value
    if normalized_key == "controls" and isinstance(value, (list, tuple)):
        return list(value)
    if normalized_key in SECRET_KEYS:
        return "<redacted>"
    if not include_sensitive and (
        normalized_key in IDENTIFYING_KEYS
        or "ssid" in normalized_key
        or "bssid" in normalized_key
    ):
        return "<redacted>"
    if normalized_key == "evidence" and isinstance(value, (list, tuple)):
        return [redact_data(item, "id", include_sensitive) for item in value]
    if isinstance(value, dict):
        return {
            str(item_key): redact_data(item_value, str(item_key), include_sensitive)
            for item_key, item_value in value.items()
        }
    if isinstance(value, (list, tuple)):
        return [redact_data(item, None, include_sensitive) for item in value]
    if isinstance(value, str):
        return redact_text(value, include_sensitive)
    return value
