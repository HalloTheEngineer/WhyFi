import unittest

from whyfi.analysis.compare import compare_reports
from whyfi.analysis.rules import analyze
from whyfi.models import CheckResult, NetworkSnapshot, Report
from whyfi.targets import parse_target


def check(
    check_id: str, status: str, host: str | None = None, port: int | None = None
) -> CheckResult:
    details = {}
    if host is not None:
        details["host"] = host
    if port is not None:
        details["port"] = port
    return CheckResult(check_id, check_id, status, check_id, details)


class RuleTests(unittest.TestCase):
    def setUp(self) -> None:
        self.snapshot = NetworkSnapshot(
            wifi={"state": "connected"},
            ip={"addresses": ["192.0.2.10"]},
            dns={"servers": ["192.0.2.53"]},
        )
        self.target = parse_target("example.com")
        self.control = parse_target("example.org")

    def test_target_tcp_failure_with_control(self) -> None:
        checks = [
            check("dns:example.com", "PASS", "example.com"),
            check("tcp:example.com:443", "FAIL", "example.com", 443),
            check("tcp:example.org:443", "PASS", "example.org", 443),
        ]
        findings = analyze(self.snapshot, checks, self.target, [self.control])
        self.assertIn(
            "target-tcp-filtering-possible", {item.finding_id for item in findings}
        )

    def test_enterprise_authentication_finding(self) -> None:
        snapshot = NetworkSnapshot(
            wifi={"state": "connected", "security": "WPA2-Enterprise", "eap": "peap"},
            ip={"addresses": []},
        )
        findings = analyze(snapshot, [], self.target, [])
        self.assertIn("enterprise-auth-check", {item.finding_id for item in findings})

    def test_portal_finding(self) -> None:
        checks = [
            CheckResult(
                "portal:indicators",
                "Portal",
                "WARN",
                "possible filter",
                {
                    "indicators": [
                        {
                            "check_id": "http:example.com:443",
                            "indicator": "HTTP status 403",
                        }
                    ]
                },
            )
        ]
        findings = analyze(self.snapshot, checks, self.target, [])
        self.assertIn("web-filter-indicators", {item.finding_id for item in findings})

    def test_report_comparison(self) -> None:
        old = Report(
            "old",
            "example.com",
            [],
            NetworkSnapshot(),
            [check("tcp:example.com:443", "PASS", "example.com", 443)],
            [],
        )
        new = Report(
            "new",
            "example.com",
            [],
            NetworkSnapshot(),
            [check("tcp:example.com:443", "FAIL", "example.com", 443)],
            [],
        )
        comparison = compare_reports(new, old)
        self.assertEqual(comparison["changes"][0]["before"], "PASS")
        self.assertEqual(comparison["changes"][0]["after"], "FAIL")

    def test_dns_detail_change_and_finding(self) -> None:
        old_dns = CheckResult(
            "dns:example.com",
            "DNS",
            "PASS",
            "old",
            {"host": "example.com", "addresses": ["192.0.2.1"]},
        )
        new_dns = CheckResult(
            "dns:example.com",
            "DNS",
            "PASS",
            "new",
            {"host": "example.com", "addresses": ["192.0.2.2"]},
        )
        old = Report("old", "example.com", [], NetworkSnapshot(), [old_dns], [])
        comparison = compare_reports(
            Report("new", "example.com", [], NetworkSnapshot(), [new_dns], []), old
        )
        self.assertEqual(comparison["detail_changes"][0]["field"], "addresses")
        findings = analyze(self.snapshot, [new_dns], self.target, [], old)
        self.assertIn("dns-answer-change", {item.finding_id for item in findings})


if __name__ == "__main__":
    unittest.main()
