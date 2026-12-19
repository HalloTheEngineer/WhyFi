"""Conservative rules that turn observations into possible explanations."""

from __future__ import annotations

from typing import Iterable

from whyfi.models import CheckResult, Finding, NetworkSnapshot, Report
from whyfi.targets import Target


def _matching(
    checks: Iterable[CheckResult],
    prefix: str,
    host: str | None = None,
    port: int | None = None,
) -> list[CheckResult]:
    result = []
    for check in checks:
        if not check.check_id.startswith(prefix):
            continue
        if host is not None and check.details.get("host") != host:
            continue
        if port is not None and check.details.get("port") != port:
            continue
        result.append(check)
    return result


def _first(
    checks: Iterable[CheckResult], prefix: str, host: str | None = None
) -> CheckResult | None:
    matches = _matching(checks, prefix, host)
    return matches[0] if matches else None


def analyze(
    snapshot: NetworkSnapshot,
    checks: list[CheckResult],
    target: Target,
    controls: list[Target],
    baseline: Report | None = None,
) -> list[Finding]:
    findings: list[Finding] = []

    def add(
        finding_id: str,
        title: str,
        status: str,
        confidence: str,
        summary: str,
        causes: list[str] | None = None,
        evidence: list[str] | None = None,
        next_check: str = "",
    ) -> None:
        findings.append(
            Finding(
                finding_id=finding_id,
                title=title,
                status=status,
                confidence=confidence,
                summary=summary,
                possible_causes=causes or [],
                evidence=evidence or [],
                next_check=next_check,
            )
        )

    state = str(snapshot.wifi.get("state", "")).lower()
    addresses = snapshot.ip.get("addresses") or []
    if state in {
        "disconnected",
        "not connected",
        "inactive",
        "failed",
        "disconnecting",
    }:
        add(
            "wifi-not-associated",
            "Wi-Fi is not associated",
            "inferred",
            "high",
            "The collected Wi-Fi state is not connected.",
            [
                "Association or 802.1X authentication failed",
                "The interface is disabled or roaming",
            ],
            ["wifi.link"],
            "Check the supplicant state and EAP configuration before testing DNS or HTTP.",
        )
    if not addresses:
        add(
            "no-ip-configuration",
            "No IP address was collected",
            "inferred",
            "medium",
            "No IPv4 or IPv6 address is present in the normalized snapshot.",
            [
                "DHCP did not complete",
                "802.1X authentication did not complete",
                "Collection permissions or parsers are incomplete",
            ],
            ["ip.configuration"],
            "Verify the interface state and DHCP/802.1X logs with the network administrator.",
        )

    security = " ".join(
        str(snapshot.wifi.get(key, "")) for key in ("security", "eap", "phase2_auth")
    ).lower()
    enterprise = any(
        marker in security for marker in ("enterprise", "802.1x", "eap", "wpa2", "wpa3")
    ) and bool(snapshot.wifi.get("eap"))
    if enterprise and not addresses:
        add(
            "enterprise-auth-check",
            "Enterprise Wi-Fi authentication needs attention",
            "inferred",
            "medium",
            "The profile exposes an EAP method but no IP address was collected.",
            [
                "EAP method or phase-2 authentication mismatch",
                "CA certificate or domain validation mismatch",
                "Credentials or server-side authorization",
            ],
            ["wifi.link", "ip.configuration"],
            "Compare the EAP, phase-2, CA, and domain settings with the working platform; do not disable certificate validation.",
        )

    target_dns = _first(checks, "dns:", target.host)
    control_dns = [_first(checks, "dns:", control.host) for control in controls]
    control_dns_pass = any(check and check.status == "PASS" for check in control_dns)
    if target_dns and target_dns.status == "FAIL":
        if control_dns_pass:
            add(
                "target-dns-failure",
                "Target DNS differs from the control",
                "inferred",
                "medium",
                "The target did not resolve while at least one control domain resolved.",
                [
                    "Target-specific DNS filtering or rewriting",
                    "Authoritative DNS or domain configuration problem",
                    "Different DNS answers between networks",
                ],
                [target_dns.check_id]
                + [
                    check.check_id
                    for check in control_dns
                    if check and check.status == "PASS"
                ],
                "Compare recursive DNS answers on a known-good network and inspect the configured DNS servers.",
            )
        else:
            add(
                "dns-failure",
                "DNS resolution is failing",
                "inferred",
                "medium",
                "The target and available controls did not provide a successful DNS control result.",
                [
                    "DNS server reachability or configuration",
                    "Captive portal or network authentication",
                    "Target and control domains both have DNS problems",
                ],
                [target_dns.check_id],
                "Check DHCP-provided DNS servers and captive-portal state.",
            )

    target_tcp = _matching(checks, "tcp:", target.host)
    failed_tcp = [check for check in target_tcp if check.status == "FAIL"]
    control_tcp_pass = any(
        check.status == "PASS"
        for control in controls
        for check in _matching(checks, "tcp:", control.host)
    )
    baseline_tcp_pass = False
    if baseline:
        baseline_tcp_pass = any(
            check.status == "PASS" and check.details.get("host") == target.host
            for check in baseline.checks
            if check.check_id.startswith("tcp:")
        )
        old_dns = _first(baseline.checks, "dns:", target.host)
        if target_dns and old_dns and target_dns.status == old_dns.status == "PASS":
            old_addresses = set(old_dns.details.get("addresses") or [])
            new_addresses = set(target_dns.details.get("addresses") or [])
            redacted = any(
                "<redacted" in str(item) for item in [*old_addresses, *new_addresses]
            )
            if (
                old_addresses
                and new_addresses
                and old_addresses != new_addresses
                and not redacted
            ):
                add(
                    "dns-answer-change",
                    "Target DNS answers changed from the baseline",
                    "inferred",
                    "medium",
                    "The target resolved successfully in both runs, but the returned address sets differ.",
                    [
                        "Normal CDN or load-balancing changes",
                        "DNS rewriting or filtering",
                        "A different recursive DNS server or network path",
                    ],
                    [target_dns.check_id],
                    "Compare the answers and DNS servers with a known-good network; address changes alone are not proof of blocking.",
                )
    if failed_tcp and control_tcp_pass:
        add(
            "target-tcp-filtering-possible",
            "Target-specific TCP failure is possible",
            "inferred",
            "high" if baseline_tcp_pass else "medium",
            "At least one target TCP port failed while a control domain connected successfully.",
            [
                "Destination-specific firewall or filter rule",
                "Target server or upstream routing problem",
                "DNS returned an address that is unreachable from this network",
            ],
            [check.check_id for check in failed_tcp],
            "Repeat the same checks on a known-good network; do not treat this as proof of a blocklist entry.",
        )
    elif failed_tcp:
        add(
            "tcp-failure",
            "TCP connectivity failed",
            "inferred",
            "low",
            "One or more target TCP connections failed without a successful control comparison.",
            [
                "Target or upstream outage",
                "Local routing or firewall",
                "Destination-specific filtering",
            ],
            [check.check_id for check in failed_tcp],
            "Add a known-working control and a known-good baseline to narrow the cause.",
        )

    target_http = _matching(checks, "http:", target.host)
    successful_tcp = any(check.status == "PASS" for check in target_tcp)
    failed_http = [check for check in target_http if check.status == "FAIL"]
    if successful_tcp and failed_http:
        add(
            "http-after-tcp-failure",
            "TCP connected but HTTP/TLS did not complete",
            "inferred",
            "medium",
            "A lower-layer connection succeeded, but at least one HTTP or TLS request failed.",
            [
                "TLS certificate validation or interception",
                "Application-layer filtering",
                "Target web server configuration",
            ],
            [check.check_id for check in failed_http],
            "Inspect the recorded TLS stage, certificate issuer, and HTTP error without disabling validation.",
        )
    if snapshot.proxy and (failed_tcp or failed_http):
        add(
            "proxy-may-affect-results",
            "Proxy settings may explain the direct-probe failure",
            "inferred",
            "low",
            "Proxy variables are present, while WhyFi's TCP/HTTP probes connect directly.",
            [
                "The network requires an explicit proxy",
                "Proxy and direct routes have different policies",
                "The target failure is unrelated to the proxy",
            ],
            [
                "proxy.configuration",
                *[check.check_id for check in [*failed_tcp, *failed_http]],
            ],
            "Compare with an authorized proxy-aware client and record whether the network requires proxy use.",
        )
    for check in failed_http:
        if check.details.get("stage") == "tls":
            add(
                f"tls-failure-{check.details.get('port', 'unknown')}",
                "TLS validation or handshake failure",
                "observed",
                "high",
                check.summary,
                [
                    "Certificate chain or hostname mismatch",
                    "TLS interception",
                    "Protocol or cipher mismatch",
                ],
                [check.check_id],
                "Compare the certificate and TLS error with a known-good network.",
            )

    portal = _first(checks, "portal:")
    if portal and portal.status == "WARN":
        add(
            "web-filter-indicators",
            "Web-filter or captive-portal indicators found",
            "inferred",
            "medium",
            portal.summary,
            [
                "Captive portal authentication",
                "HTTP proxy or web-filter policy",
                "Target application returning an authorization response",
            ],
            [portal.check_id],
            "Review the sanitized response headers and excerpt; confirm policy with the network administrator.",
        )

    if baseline:
        current_by_id = {check.check_id: check for check in checks}
        regressions = []
        for old in baseline.checks:
            new = current_by_id.get(old.check_id)
            if (
                old.status == "PASS"
                and new
                and new.status in {"FAIL", "WARN"}
                and old.details.get("host") == target.host
            ):
                regressions.append(new.check_id)
        if regressions:
            add(
                "baseline-regression",
                "Target result regressed from the baseline",
                "inferred",
                "high",
                "A target check passed in the baseline and failed or warned in this run.",
                [
                    "Network policy changed",
                    "Target service changed",
                    "A different DNS answer or route is in use",
                ],
                regressions,
                "Compare the two reports' evidence and repeat the test to rule out a transient failure.",
            )

    if not findings:
        target_checks = [target_dns, *target_tcp, *target_http]
        target_failures = [
            check
            for check in target_checks
            if check and check.status in {"FAIL", "WARN"}
        ]
        successful_connection = any(
            check.status == "PASS" for check in [*target_tcp, *target_http]
        )
        if successful_connection and not target_failures:
            add(
                "no-failure-observed",
                "No target connectivity failure was observed",
                "observed",
                "high",
                "At least one target check passed and no diagnostic rule found a failure pattern.",
                evidence=[
                    check.check_id
                    for check in target_checks
                    if check and check.status == "PASS"
                ],
                next_check="Repeat on the affected network and compare with a baseline if the issue is intermittent.",
            )
        else:
            add(
                "insufficient-evidence",
                "Insufficient evidence for a conclusion",
                "unknown",
                "high",
                "The run did not collect enough successful target evidence to distinguish local, network, and server causes.",
                evidence=[
                    check.check_id
                    for check in checks
                    if check.status in {"FAIL", "SKIPPED", "UNKNOWN"}
                ],
                next_check="Check collector errors, permissions, and the target/control configuration.",
            )
    return findings
