"""Common collector helpers and interfaces."""

from __future__ import annotations

from abc import ABC, abstractmethod
import os
import platform
import re
from typing import Any
from urllib.parse import urlsplit, urlunsplit

from whyfi.models import NetworkSnapshot


class Collector(ABC):
    name = "unknown"

    @abstractmethod
    def collect(self, timeout: float = 5.0) -> NetworkSnapshot:
        """Collect a snapshot without changing system configuration."""


class UnsupportedCollector(Collector):
    def __init__(self, platform_name: str) -> None:
        self.name = platform_name

    def collect(self, timeout: float = 5.0) -> NetworkSnapshot:
        return NetworkSnapshot(
            system=system_snapshot(),
            proxy=proxy_snapshot(),
            collection_errors=[f"No collector is implemented for {self.name}"],
        )


def system_snapshot() -> dict[str, Any]:
    return {
        "os": platform.system() or "unknown",
        "release": platform.release(),
        "machine": platform.machine(),
        "python": platform.python_version(),
    }


def _safe_url(value: str) -> str:
    """Remove URL user information before retaining a proxy setting."""
    try:
        parsed = urlsplit(value)
        if parsed.hostname is None:
            return value
        host = parsed.hostname
        if ":" in host:
            host = f"[{host}]"
        if parsed.port:
            host += f":{parsed.port}"
        return urlunsplit((parsed.scheme, host, parsed.path, parsed.query, ""))
    except ValueError:
        return "<invalid-proxy-url>"


def proxy_snapshot() -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key in (
        "HTTP_PROXY",
        "HTTPS_PROXY",
        "ALL_PROXY",
        "NO_PROXY",
        "http_proxy",
        "https_proxy",
        "all_proxy",
        "no_proxy",
    ):
        value = os.environ.get(key)
        if value:
            result[key] = (
                _safe_url(value)
                if "proxy" in key.lower() and key.lower() != "no_proxy"
                else value
            )
    return result


def normalize_key(value: str) -> str:
    value = value.strip().lower().replace("-", " ")
    value = re.sub(r"[._]+", " ", value)
    value = re.sub(r"\s+", "_", value)
    return value.strip("_")


def parse_key_values(text: str) -> dict[str, str]:
    result: dict[str, str] = {}
    for line in text.splitlines():
        if ":" not in line:
            continue
        key, value = line.split(":", 1)
        normalized = normalize_key(key)
        if normalized:
            result[normalized] = value.strip()
    return result


def nmcli_fields(line: str) -> list[str]:
    """Split nmcli's colon-separated output while honoring backslash escapes."""
    fields: list[str] = []
    current: list[str] = []
    escaped = False
    for character in line.rstrip("\r\n"):
        if escaped:
            current.append(character)
            escaped = False
        elif character == "\\":
            escaped = True
        elif character == ":":
            fields.append("".join(current))
            current = []
        else:
            current.append(character)
    if escaped:
        current.append("\\")
    fields.append("".join(current))
    return fields


def nmcli_value(line: str) -> tuple[str, str]:
    key, separator, value = line.partition(":")
    if not separator:
        return line.strip(), ""
    return key.strip(), value.replace("\\:", ":").replace("\\\\", "\\").strip()


def command_error(result: Any) -> str:
    if result.error:
        return str(result.error)
    detail = (result.stderr or result.stdout or "command failed").strip().splitlines()
    return (detail[0] if detail else "command failed")[:300]
