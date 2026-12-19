import json
import tempfile
import unittest

from whyfi.models import CheckResult, NetworkSnapshot, Report
from whyfi.redact import redact_text
from whyfi.reporters.json_report import dump_report, load_report
from whyfi.reporters.markdown_report import render_markdown
from whyfi.reporters.output import write_reports


def sample_report() -> Report:
    return Report(
        label="test-run",
        target="example.com",
        controls=["example.org"],
        generated_at="2026-01-01T00:00:00+00:00",
        snapshot=NetworkSnapshot(
            wifi={"ssid": "ExampleCampus", "bssid": "02:00:00:00:00:10"},
            ip={"addresses": ["192.0.2.10/24"]},
        ),
        checks=[
            CheckResult(
                "test.check",
                "Test check",
                "PASS",
                "observed",
                {
                    "password": "do-not-store",
                    "address": "192.0.2.10",
                    "mac": "02:00:00:00:00:10",
                },
            )
        ],
        findings=[],
    )


class ReporterTests(unittest.TestCase):
    def test_redaction_and_sensitive_opt_in(self) -> None:
        report = sample_report()
        sanitized = dump_report(report)
        self.assertNotIn("do-not-store", sanitized)
        self.assertNotIn("192.0.2.10", sanitized)
        self.assertNotIn("ExampleCampus", sanitized)
        self.assertNotIn("02:00:00:00:00:10", sanitized)
        sensitive = dump_report(report, include_sensitive=True)
        self.assertIn("192.0.2.10", sensitive)
        self.assertIn("ExampleCampus", sensitive)
        self.assertNotIn("do-not-store", sensitive)

    def test_url_credentials_are_always_removed(self) -> None:
        self.assertNotIn(
            "secret",
            redact_text("https://user:secret@example.com", include_sensitive=True),
        )

    def test_redaction_preserves_check_ids_for_comparison(self) -> None:
        report = sample_report()
        report.checks[0].check_id = "tcp:127.0.0.1:443"
        sanitized = dump_report(report)
        self.assertIn("tcp:127.0.0.1:443", sanitized)

    def test_markdown_and_file_round_trip(self) -> None:
        report = sample_report()
        markdown = render_markdown(report)
        self.assertIn("# WhyFi diagnostic report", markdown)
        self.assertIn("Test check", markdown)
        with tempfile.TemporaryDirectory() as temporary:
            json_path, markdown_path = write_reports(report, temporary)
            self.assertTrue(json_path.is_file())
            self.assertTrue(markdown_path.is_file())
            loaded = load_report(json_path)
            self.assertEqual(loaded.label, report.label)
            self.assertEqual(loaded.checks[0].check_id, "test.check")
            json.loads(json_path.read_text(encoding="utf-8"))


if __name__ == "__main__":
    unittest.main()
