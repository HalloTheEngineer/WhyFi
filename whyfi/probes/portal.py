"""Passive interpretation of HTTP responses for portal/filter indicators."""

from __future__ import annotations

from typing import Iterable
from urllib.parse import urlsplit

from whyfi.models import CheckResult

MARKERS = (
    "captive portal",
    "access denied",
    "request blocked",
    "blocked by",
    "firewall",
    "proxy authentication",
    "authentication required",
    "login required",
    "acceptable use",
    "network authorization",
)


def http_indicators(check: CheckResult) -> list[str]:
    details = check.details
    indicators: list[str] = []
    status = details.get("status_code")
    if status in {401, 403, 406, 407, 409, 451, 511}:
        indicators.append(
            f"HTTP status {status} can indicate filtering or required authentication"
        )
    headers = {
        str(key).lower(): str(value)
        for key, value in (details.get("headers") or {}).items()
    }
    if "proxy-authenticate" in headers:
        indicators.append("Proxy-Authenticate header is present")
    location = headers.get("location")
    if location:
        redirected_host = urlsplit(location).hostname
        if redirected_host and redirected_host != details.get("host"):
            indicators.append(f"Redirect to a different host: {redirected_host}")
    body = str(details.get("body_excerpt", "")).lower()
    for marker in MARKERS:
        if marker in body:
            indicators.append(f"Response text contains {marker!r}")
    return list(dict.fromkeys(indicators))


def probe_portal(checks: Iterable[CheckResult]) -> CheckResult:
    http_checks = [check for check in checks if check.check_id.startswith("http:")]
    findings = []
    for check in http_checks:
        for indicator in http_indicators(check):
            findings.append({"check_id": check.check_id, "indicator": indicator})
    if findings:
        return CheckResult(
            check_id="portal:indicators",
            title="Captive portal and web-filter indicators",
            status="WARN",
            summary=f"Found {len(findings)} possible portal/filter indicator(s)",
            details={"indicators": findings},
        )
    if http_checks:
        return CheckResult(
            check_id="portal:indicators",
            title="Captive portal and web-filter indicators",
            status="PASS",
            summary="No obvious portal/filter signature in the collected HTTP responses",
            details={"indicators": []},
        )
    return CheckResult(
        check_id="portal:indicators",
        title="Captive portal and web-filter indicators",
        status="SKIPPED",
        summary="No HTTP response was available to inspect",
    )
