import contextlib
import io
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from whyfi.cli import main
from whyfi.models import CheckResult, NetworkSnapshot, Report
from whyfi.reporters.json_report import dump_report


def report(label: str, status: str = "PASS") -> Report:
    return Report(
        label=label,
        target="example.com",
        controls=["example.org"],
        generated_at="2026-01-01T00:00:00+00:00",
        snapshot=NetworkSnapshot(),
        checks=[CheckResult("test.check", "Test check", status, "synthetic")],
        findings=[],
    )


class CliTests(unittest.TestCase):
    def test_default_diagnose_command_is_single_entry_point(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            with patch(
                "whyfi.cli.run_diagnosis", return_value=report("cli-test")
            ) as runner:
                output = io.StringIO()
                with contextlib.redirect_stdout(output):
                    exit_code = main(
                        [
                            "--target",
                            "example.com",
                            "--control",
                            "example.org",
                            "--label",
                            "cli-test",
                            "--output-dir",
                            temporary,
                        ]
                    )
                self.assertEqual(exit_code, 0)
                runner.assert_called_once()
                self.assertIn("JSON report:", output.getvalue())
                self.assertEqual(len(list(Path(temporary).glob("*/report.json"))), 1)

    def test_compare_command(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            current = Path(temporary) / "current.json"
            baseline = Path(temporary) / "baseline.json"
            current.write_text(dump_report(report("current", "FAIL")), encoding="utf-8")
            baseline.write_text(
                dump_report(report("baseline", "PASS")), encoding="utf-8"
            )
            output = io.StringIO()
            with contextlib.redirect_stdout(output):
                exit_code = main(["compare", str(current), str(baseline)])
            self.assertEqual(exit_code, 0)
            self.assertIn("Test check", output.getvalue())
            self.assertIn("FAIL", output.getvalue())


if __name__ == "__main__":
    unittest.main()
