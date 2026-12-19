"""Read-only Linux collectors using NetworkManager, iw, ip, and resolvectl."""

from __future__ import annotations

import json
from pathlib import Path
import re
from typing import Any, Callable

from whyfi.command import CommandResult, run_command
from whyfi.collectors.base import (
    Collector,
    command_error,
    nmcli_fields,
    nmcli_value,
    proxy_snapshot,
    system_snapshot,
)
from whyfi.models import NetworkSnapshot


def parse_nmcli_devices(text: str) -> list[dict[str, str]]:
    rows = []
    for line in text.splitlines():
        fields = nmcli_fields(line)
        if len(fields) >= 4:
            rows.append(
                {
                    "device": fields[0],
                    "type": fields[1],
                    "state": fields[2],
                    "connection": fields[3],
                }
            )
    return rows


def parse_nmcli_wifi(text: str) -> list[dict[str, str]]:
    rows = []
    for line in text.splitlines():
        fields = nmcli_fields(line)
        if len(fields) >= 10:
            rows.append(
                {
                    "active": fields[0],
                    "ssid": fields[1],
                    "bssid": fields[2],
                    "mode": fields[3],
                    "channel": fields[4],
                    "frequency": fields[5],
                    "rate": fields[6],
                    "signal": fields[7],
                    "bars": fields[8],
                    "security": fields[9],
                }
            )
    return rows


def parse_iw_dev(text: str) -> list[dict[str, str]]:
    interfaces: list[dict[str, str]] = []
    current: dict[str, str] | None = None
    for line in text.splitlines():
        stripped = line.strip()
        match = re.match(r"Interface\s+(\S+)", stripped)
        if match:
            current = {"interface": match.group(1)}
            interfaces.append(current)
            continue
        if current is None:
            continue
        for key in ("addr", "ssid", "type", "channel", "txpower"):
            if stripped.startswith(key + " "):
                current[key] = stripped[len(key) :].strip()
                break
    return interfaces


def parse_iw_link(text: str) -> dict[str, str]:
    result: dict[str, str] = {}
    first_line = next((line.strip() for line in text.splitlines() if line.strip()), "")
    match = re.search(r"Connected to\s+([0-9A-Fa-f:.-]+)", first_line, re.IGNORECASE)
    if match:
        result["bssid"] = match.group(1)
    elif "Not connected" in first_line:
        result["state"] = "disconnected"
    for line in text.splitlines():
        stripped = line.strip()
        for key in ("SSID", "freq", "signal", "tx bitrate", "rx bitrate"):
            if stripped.lower().startswith(key.lower() + ":"):
                normalized = key.lower().replace(" ", "_")
                result[normalized] = stripped.split(":", 1)[1].strip()
    if "bssid" in result:
        result["state"] = "connected"
    return result


def parse_ip_address_json(text: str) -> tuple[list[dict[str, Any]], list[str]]:
    raw = json.loads(text)
    adapters: list[dict[str, Any]] = []
    addresses: list[str] = []
    for item in raw if isinstance(raw, list) else []:
        adapter: dict[str, Any] = {
            "interface": item.get("ifname", ""),
            "addresses": [],
        }
        for address in item.get("addr_info") or []:
            local = address.get("local")
            if not local:
                continue
            prefix = address.get("prefixlen")
            value = f"{local}/{prefix}" if prefix is not None else str(local)
            entry = {
                "family": address.get("family", ""),
                "address": str(local),
                "prefixlen": prefix,
                "scope": address.get("scope", ""),
            }
            adapter["addresses"].append(entry)
            addresses.append(value)
        adapters.append(adapter)
    return adapters, addresses


def parse_ip_route_json(text: str, family: str = "ipv4") -> list[dict[str, Any]]:
    raw = json.loads(text)
    routes = []
    for item in raw if isinstance(raw, list) else []:
        routes.append(
            {
                "family": family,
                "destination": item.get("dst") or "default",
                "gateway": item.get("gateway"),
                "device": item.get("dev"),
                "metric": item.get("metric"),
                "scope": item.get("scope"),
            }
        )
    return routes


def parse_resolvectl(text: str) -> dict[str, Any]:
    servers: list[str] = []
    domains: list[str] = []
    current_server = None
    for line in text.splitlines():
        stripped = line.strip()
        lowered = stripped.lower()
        if lowered.startswith("current dns server:"):
            current_server = stripped.split(":", 1)[1].strip()
        elif lowered.startswith("dns servers:"):
            servers.extend(
                item.strip()
                for item in stripped.split(":", 1)[1].split()
                if item.strip()
            )
        elif lowered.startswith("dns domain:"):
            domains.extend(
                item.strip()
                for item in stripped.split(":", 1)[1].split()
                if item.strip()
            )
    return {
        "servers": list(dict.fromkeys(servers)),
        "search_domains": list(dict.fromkeys(domains)),
        "current_server": current_server,
    }


def parse_resolv_conf(text: str) -> dict[str, Any]:
    servers: list[str] = []
    domains: list[str] = []
    for line in text.splitlines():
        line = line.split("#", 1)[0].split(";", 1)[0].strip()
        fields = line.split()
        if not fields:
            continue
        if fields[0] == "nameserver" and len(fields) > 1:
            servers.append(fields[1])
        elif fields[0] in {"search", "domain"}:
            domains.extend(fields[1:])
    return {"servers": servers, "search_domains": domains, "current_server": None}


class LinuxCollector(Collector):
    name = "linux"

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
        devices = self._run(
            ["nmcli", "-t", "-f", "DEVICE,TYPE,STATE,CONNECTION", "dev", "status"],
            timeout,
            errors,
        )
        device_rows = parse_nmcli_devices(devices.stdout) if devices.ok else []
        snapshot.wifi["devices"] = device_rows
        wifi_device = next(
            (
                row
                for row in device_rows
                if "wifi" in row["type"].lower() or "wireless" in row["type"].lower()
            ),
            None,
        )
        if wifi_device:
            snapshot.wifi.update(
                {
                    "interface": wifi_device["device"],
                    "state": wifi_device["state"],
                    "connection": wifi_device["connection"],
                }
            )

        wifi_list = self._run(
            [
                "nmcli",
                "-t",
                "-f",
                "ACTIVE,SSID,BSSID,MODE,CHAN,FREQ,RATE,SIGNAL,BARS,SECURITY",
                "dev",
                "wifi",
                "list",
            ],
            timeout,
            errors,
        )
        wifi_rows = parse_nmcli_wifi(wifi_list.stdout) if wifi_list.ok else []
        active_wifi = next((row for row in wifi_rows if row["active"] == "*"), None)
        if active_wifi:
            snapshot.wifi.update(
                {
                    key: value
                    for key, value in active_wifi.items()
                    if key != "active" and value
                }
            )

        interface = snapshot.wifi.get("interface")
        iw_dev = self._run(["iw", "dev"], timeout, errors)
        iw_interfaces = parse_iw_dev(iw_dev.stdout) if iw_dev.ok else []
        snapshot.wifi["iw_interfaces"] = iw_interfaces
        if not interface and iw_interfaces:
            interface = iw_interfaces[0].get("interface")
            snapshot.wifi["interface"] = interface
        if interface:
            link = self._run(["iw", "dev", interface, "link"], timeout, errors)
            if link.ok:
                snapshot.wifi.update(parse_iw_link(link.stdout))
            if snapshot.wifi.get("connection"):
                profile = self._run(
                    [
                        "nmcli",
                        "-t",
                        "-f",
                        "connection.id,connection.type,802-11-wireless.ssid,802-11-wireless-security.key-mgmt,802-1x.eap,802-1x.phase2-auth,802-1x.ca-cert,802-1x.domain-suffix-match,802-11-wireless-security.pmf",
                        "con",
                        "show",
                        snapshot.wifi["connection"],
                    ],
                    timeout,
                    errors,
                )
                if profile.ok:
                    values = dict(
                        nmcli_value(line)
                        for line in profile.stdout.splitlines()
                        if ":" in line
                    )
                    snapshot.wifi["profile"] = values
                    snapshot.wifi["security"] = values.get(
                        "802-11-wireless-security.key-mgmt",
                        snapshot.wifi.get("security"),
                    )
                    snapshot.wifi["eap"] = values.get("802-1x.eap")
                    snapshot.wifi["phase2_auth"] = values.get("802-1x.phase2-auth")
                    snapshot.wifi["ca_cert"] = values.get("802-1x.ca-cert")
                    snapshot.wifi["domain_suffix_match"] = values.get(
                        "802-1x.domain-suffix-match"
                    )
                    snapshot.wifi["pmf"] = values.get("802-11-wireless-security.pmf")

        address_result = self._run(["ip", "-json", "address", "show"], timeout, errors)
        if address_result.ok:
            try:
                adapters, addresses = parse_ip_address_json(address_result.stdout)
                snapshot.ip["adapters"] = adapters
                snapshot.ip["addresses"] = addresses
            except (ValueError, TypeError) as error:
                errors.append(f"ip address parser: {error}")
        route_result = self._run(["ip", "-json", "route", "show"], timeout, errors)
        route6_result = self._run(
            ["ip", "-json", "-6", "route", "show"], timeout, errors
        )
        routes = []
        for result, family in ((route_result, "ipv4"), (route6_result, "ipv6")):
            if result.ok:
                try:
                    routes.extend(parse_ip_route_json(result.stdout, family))
                except (ValueError, TypeError) as error:
                    errors.append(f"ip route parser: {error}")
        snapshot.routes = routes
        snapshot.ip["gateways"] = list(
            dict.fromkeys(
                str(route["gateway"])
                for route in routes
                if route.get("gateway")
                and route.get("destination") in {"default", "0.0.0.0/0", "::/0"}
            )
        )

        resolve = self._run(["resolvectl", "status"], timeout, errors)
        dns = (
            parse_resolvectl(resolve.stdout)
            if resolve.ok
            else {"servers": [], "search_domains": [], "current_server": None}
        )
        if not dns["servers"]:
            try:
                dns = parse_resolv_conf(
                    Path("/etc/resolv.conf").read_text(errors="replace")
                )
            except OSError as error:
                errors.append(f"resolv.conf: {error}")
        snapshot.dns = dns
        return snapshot
