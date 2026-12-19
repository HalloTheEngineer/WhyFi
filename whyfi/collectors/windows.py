"""Read-only Windows collectors using netsh, ipconfig, and route print."""

from __future__ import annotations

import re
from typing import Any, Callable

from whyfi.command import CommandResult, run_command
from whyfi.collectors.base import (
    Collector,
    command_error,
    normalize_key,
    parse_key_values,
    proxy_snapshot,
    system_snapshot,
)
from whyfi.models import NetworkSnapshot


def parse_netsh_interfaces(text: str) -> list[dict[str, str]]:
    interfaces: list[dict[str, str]] = []
    current: dict[str, str] | None = None
    for line in text.splitlines():
        stripped = line.strip()
        if not stripped:
            continue
        if stripped.lower().startswith("there is") or stripped.lower().startswith(
            "there are"
        ):
            continue
        if ":" not in stripped:
            continue
        key, value = stripped.split(":", 1)
        normalized = normalize_key(key)
        if normalized == "name" and value.strip():
            current = {"name": value.strip()}
            interfaces.append(current)
        elif current is not None and normalized:
            current[normalized] = value.strip()
    return interfaces


def parse_netsh_profile(text: str) -> dict[str, str]:
    """Retain non-secret 802.1X/EAP settings from netsh profile output."""
    result: dict[str, str] = {}
    excluded = (
        "password",
        "passwd",
        "secret",
        "credential",
        "identity",
        "username",
        "private_key",
        "security_key",
        "user",
    )
    for key, value in parse_key_values(text).items():
        if not value or any(marker in key for marker in excluded):
            continue
        if any(
            marker in key
            for marker in (
                "eap",
                "802",
                "authentication",
                "cipher",
                "connection_mode",
                "pmf",
                "server_validation",
                "domain_suffix",
            )
        ):
            result[key] = value
    return result


def _clean_ipconfig_value(value: str) -> str:
    return re.sub(
        r"\s*\((?:Preferred|Deprecated|Tentative|Duplicate)\)",
        "",
        value,
        flags=re.IGNORECASE,
    ).strip()


def parse_ipconfig(text: str) -> dict[str, Any]:
    result: dict[str, Any] = {"global": {}, "adapters": []}
    current: dict[str, Any] | None = None
    last_key: str | None = None
    for line in text.splitlines():
        stripped = line.strip()
        if not stripped:
            continue
        if "adapter" in stripped.lower() and stripped.endswith(":"):
            current = {"name": stripped[:-1], "settings": {}}
            result["adapters"].append(current)
            last_key = None
            continue
        if ":" not in stripped:
            if (
                current is not None
                and last_key
                and re.fullmatch(r"[0-9A-Fa-f:.%]+", stripped)
            ):
                current["settings"][last_key] = (
                    f"{current['settings'].get(last_key, '')} {stripped}".strip()
                )
            continue
        key, value = stripped.split(":", 1)
        normalized = normalize_key(key.replace(".", " "))
        value = _clean_ipconfig_value(value)
        if not normalized and last_key and value:
            if current is None:
                result["global"][last_key] = (
                    f"{result['global'].get(last_key, '')} {value}".strip()
                )
            else:
                current["settings"][last_key] = (
                    f"{current['settings'].get(last_key, '')} {value}".strip()
                )
            continue
        if not normalized:
            continue
        last_key = normalized
        if current is None:
            result["global"][normalized] = value
        else:
            current["settings"][normalized] = value
    addresses: list[str] = []
    gateways: list[str] = []
    dns_servers: list[str] = []
    for adapter in result["adapters"]:
        settings = adapter["settings"]
        for key, value in settings.items():
            values = [item for item in re.split(r"[\s,;]+", value) if item]
            if (
                "ipv4_address" in key
                or "ipv6_address" in key
                or "temporary_ipv6_address" in key
            ):
                addresses.extend(values)
            elif "default_gateway" in key:
                gateways.extend(values)
            elif "dns_servers" in key:
                dns_servers.extend(values)
        adapter["dhcp_enabled"] = settings.get("dhcp_enabled")
    result["addresses"] = list(dict.fromkeys(value for value in addresses if value))
    result["gateways"] = list(dict.fromkeys(value for value in gateways if value))
    result["dns_servers"] = list(dict.fromkeys(value for value in dns_servers if value))
    return result


def parse_route_print(text: str) -> list[dict[str, Any]]:
    routes: list[dict[str, Any]] = []
    pattern = re.compile(
        r"^\s*(\d+\.\d+\.\d+\.\d+)\s+(\d+\.\d+\.\d+\.\d+)\s+"
        r"(\d+\.\d+\.\d+\.\d+)\s+(\d+\.\d+\.\d+\.\d+)\s+(\d+)"
    )
    for line in text.splitlines():
        match = pattern.match(line)
        if match:
            routes.append(
                {
                    "family": "ipv4",
                    "destination": match.group(1),
                    "netmask": match.group(2),
                    "gateway": match.group(3),
                    "interface": match.group(4),
                    "metric": int(match.group(5)),
                }
            )
    return routes


class WindowsCollector(Collector):
    name = "windows"

    def __init__(self, runner: Callable[..., CommandResult] = run_command) -> None:
        self.runner = runner

    def _run(self, args: list[str], timeout: float, errors: list[str]) -> CommandResult:
        result = self.runner(args, timeout=timeout)
        if not result.ok:
            errors.append(f"{' '.join(args[:2])}: {command_error(result)}")
        return result

    def collect(self, timeout: float = 5.0) -> NetworkSnapshot:
        snapshot = NetworkSnapshot(system=system_snapshot(), proxy=proxy_snapshot())
        errors = snapshot.collection_errors
        interfaces_result = self._run(
            ["netsh", "wlan", "show", "interfaces"], timeout, errors
        )
        interfaces = (
            parse_netsh_interfaces(interfaces_result.stdout)
            if interfaces_result.ok
            else []
        )
        snapshot.wifi["interfaces"] = interfaces
        selected = next(
            (
                item
                for item in interfaces
                if item.get("state", "").lower() == "connected"
            ),
            None,
        )
        if selected is None and interfaces:
            selected = interfaces[0]
        if selected:
            snapshot.wifi.update(
                {
                    "interface": selected.get("name"),
                    "description": selected.get("description"),
                    "state": selected.get("state"),
                    "ssid": selected.get("ssid"),
                    "bssid": selected.get("bssid"),
                    "security": selected.get("authentication"),
                    "cipher": selected.get("cipher"),
                    "radio_type": selected.get("radio_type"),
                    "channel": selected.get("channel"),
                    "signal": selected.get("signal"),
                    "connection_mode": selected.get("connection_mode"),
                }
            )
            ssid = selected.get("ssid")
            if ssid:
                # Deliberately do not use key=clear or request profile credentials.
                profile = self._run(
                    ["netsh", "wlan", "show", "profiles", f"name={ssid}"],
                    timeout,
                    errors,
                )
                if profile.ok:
                    profile_values = parse_netsh_profile(profile.stdout)
                    snapshot.wifi["profile"] = profile_values
                    snapshot.wifi["profile_output_available"] = True
                    snapshot.wifi["eap"] = profile_values.get(
                        "eap_type", snapshot.wifi.get("eap")
                    )
                    snapshot.wifi["pmf"] = profile_values.get(
                        "pmf", snapshot.wifi.get("pmf")
                    )

        ipconfig_result = self._run(["ipconfig", "/all"], timeout, errors)
        ipconfig = (
            parse_ipconfig(ipconfig_result.stdout)
            if ipconfig_result.ok
            else {
                "global": {},
                "adapters": [],
                "addresses": [],
                "gateways": [],
                "dns_servers": [],
            }
        )
        snapshot.ip = {
            "adapters": ipconfig.get("adapters", []),
            "addresses": ipconfig.get("addresses", []),
            "gateways": ipconfig.get("gateways", []),
            "dhcp": [
                adapter.get("dhcp_enabled")
                for adapter in ipconfig.get("adapters", [])
                if adapter.get("dhcp_enabled")
            ],
        }
        snapshot.dns = {
            "servers": ipconfig.get("dns_servers", []),
            "search_domains": [],
            "current_server": None,
        }
        route_result = self._run(["route", "print"], timeout, errors)
        snapshot.routes = (
            parse_route_print(route_result.stdout) if route_result.ok else []
        )
        return snapshot
