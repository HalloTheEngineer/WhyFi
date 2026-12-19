"""Orchestration for one complete diagnostic run."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Callable

from whyfi.analysis.compare import compare_reports
from whyfi.analysis.rules import analyze
from whyfi.collectors import detect_collector
from whyfi.collectors.base import Collector
from whyfi.config import Config
from whyfi.models import CheckResult, NetworkSnapshot, Report
from whyfi.probes import (
    probe_dns,
    probe_gateway,
    probe_http,
    probe_portal,
    probe_public_ip,
    probe_tcp,
)
from whyfi.targets import parse_target


def load_report(path: str | Path) -> Report:
    with Path(path).open(encoding="utf-8") as handle:
        return Report.from_dict(json.load(handle))


def snapshot_checks(snapshot: NetworkSnapshot) -> list[CheckResult]:
    checks = []
    errors = snapshot.collection_errors
    checks.append(
        CheckResult(
            check_id="network.collection",
            title="Local information collection",
            status="WARN" if errors else "PASS",
            summary=f"Collected with {len(errors)} warning(s)"
            if errors
            else "Local snapshot collected",
            details={"errors": errors},
        )
    )
    state = str(snapshot.wifi.get("state", "")).lower()
    if state in {"connected", "active", "activated"} or snapshot.wifi.get("bssid"):
        wifi_status = "PASS"
        wifi_summary = "Wi-Fi link is connected"
    elif state:
        wifi_status = (
            "FAIL" if state in {"disconnected", "failed", "inactive"} else "WARN"
        )
        wifi_summary = f"Wi-Fi state: {state}"
    else:
        wifi_status = "SKIPPED"
        wifi_summary = "Wi-Fi state was not available"
    checks.append(
        CheckResult(
            check_id="wifi.link",
            title="Wi-Fi link",
            status=wifi_status,
            summary=wifi_summary,
            details={
                "state": snapshot.wifi.get("state"),
                "interface": snapshot.wifi.get("interface"),
            },
        )
    )
    addresses = snapshot.ip.get("addresses") or []
    checks.append(
        CheckResult(
            check_id="ip.configuration",
            title="IP configuration",
            status="PASS" if addresses else ("WARN" if errors else "FAIL"),
            summary=f"Collected {len(addresses)} IP address(es)"
            if addresses
            else "No IP addresses were collected",
            details={
                "addresses": addresses,
                "gateways": snapshot.ip.get("gateways", []),
            },
        )
    )
    dns_servers = snapshot.dns.get("servers") or []
    checks.append(
        CheckResult(
            check_id="dns.configuration",
            title="DNS configuration",
            status="PASS" if dns_servers else "WARN",
            summary=f"Collected {len(dns_servers)} DNS server(s)"
            if dns_servers
            else "No DNS servers were collected",
            details={
                "servers": dns_servers,
                "search_domains": snapshot.dns.get("search_domains", []),
            },
        )
    )
    checks.append(
        CheckResult(
            check_id="proxy.configuration",
            title="Proxy environment",
            status="INFO",
            summary="Proxy variables were collected"
            if snapshot.proxy
            else "No common proxy variables are set",
            details=snapshot.proxy,
        )
    )
    return checks


def _safe_probe(
    callback: Callable[[], CheckResult], check_id: str, title: str
) -> CheckResult:
    try:
        return callback()
    except Exception as error:  # Keep one failed probe from hiding all other evidence.
        return CheckResult(
            check_id=check_id,
            title=title,
            status="UNKNOWN",
            summary=f"Probe could not complete: {type(error).__name__}",
            details={"error_type": type(error).__name__, "error": str(error)},
        )


def run_diagnosis(config: Config, collector: Collector | None = None) -> Report:
    target = parse_target(config.target)
    parsed_controls = [parse_target(control) for control in config.controls]
    controls = [control for control in parsed_controls if control.host != target.host]
    snapshot = (collector or detect_collector()).collect(timeout=config.timeout)
    checks = snapshot_checks(snapshot)
    seen = {check.check_id for check in checks}

    def add(check: CheckResult) -> None:
        if check.check_id not in seen:
            checks.append(check)
            seen.add(check.check_id)

    all_targets = [target, *controls]
    for item in all_targets:
        add(
            _safe_probe(
                lambda item=item: probe_dns(item, config.timeout),
                f"dns:{item.host}",
                f"DNS resolution for {item.host}",
            )
        )
    add(
        _safe_probe(
            lambda: probe_gateway(snapshot, config.timeout),
            "gateway:ping",
            "Gateway reachability",
        )
    )

    target_ports = sorted(set(config.ports) | {target.port})
    for port in target_ports:
        add(
            _safe_probe(
                lambda port=port: probe_tcp(target, port, config.timeout),
                f"tcp:{target.host}:{port}",
                f"TCP {port} connection to {target.host}",
            )
        )
    for control in controls:
        add(
            _safe_probe(
                lambda control=control: probe_tcp(
                    control, control.port, config.timeout
                ),
                f"tcp:{control.host}:{control.port}",
                f"TCP {control.port} connection to {control.host}",
            )
        )

    for port in target_ports:
        add(
            _safe_probe(
                lambda port=port: probe_http(target, port, config.timeout),
                f"http:{target.host}:{port}",
                f"HTTP request to {target.host}:{port}",
            )
        )
    for control in controls:
        add(
            _safe_probe(
                lambda control=control: probe_http(
                    control, control.port, config.timeout
                ),
                f"http:{control.host}:{control.port}",
                f"HTTP request to {control.host}:{control.port}",
            )
        )
    add(
        _safe_probe(
            lambda: probe_portal(checks),
            "portal:indicators",
            "Captive portal and web-filter indicators",
        )
    )
    if config.public_ip_url:
        add(
            _safe_probe(
                lambda: probe_public_ip(config.public_ip_url or "", config.timeout),
                "public_ip:egress",
                "Optional public egress address",
            )
        )

    baseline = load_report(config.baseline) if config.baseline else None
    report = Report(
        label=config.label,
        target=config.target,
        controls=list(config.controls),
        snapshot=snapshot,
        checks=checks,
        findings=[],
        options={
            "timeout_seconds": config.timeout,
            "ports": list(config.ports),
            "effective_target_ports": target_ports,
            "direct_connections": True,
            "include_sensitive": config.include_sensitive,
            "public_ip_lookup": bool(config.public_ip_url),
        },
    )
    if baseline:
        report.baseline_comparison = compare_reports(report, baseline)
    report.findings = analyze(snapshot, checks, target, controls, baseline)
    return report
