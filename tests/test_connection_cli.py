import contextlib
import io
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from whyfi.cli import main
from whyfi.connection.base import ConnectionAdapter
from whyfi.connection.models import AttemptResult, ProfileInventory, WiFiProfile
from whyfi.models import CheckResult, NetworkSnapshot, Report


def profile(name="ExampleCampus"):
    return WiFiProfile(
        name=name,
        profile_id=f"{name}-id",
        ssid="ExampleCampus",
        platform="test",
        security="test-security",
    )


def snapshot():
    return NetworkSnapshot(
        system={"os": "test"},
        wifi={"state": "connected"},
        ip={"addresses": ["192.0.2.10/24"], "gateways": ["192.0.2.1"]},
        dns={"servers": ["192.0.2.53"]},
    )


def diagnostic_report():
    return Report(
        label="test-diagnostic",
        target="example.com",
        controls=["example.org"],
        snapshot=snapshot(),
        checks=[
            CheckResult(
                "tcp:example.com:443",
                "TCP test",
                "PASS",
                "synthetic pass",
                {"host": "example.com", "port": 443},
            )
        ],
        findings=[],
    )


class FakeAdapter(ConnectionAdapter):
    platform = "test"

    def __init__(self, profiles=None, current=None):
        self.profiles = profiles if profiles is not None else [profile()]
        self.current = current
        self.connect_calls = []

    def inventory(self):
        return ProfileInventory(
            platform=self.platform,
            profiles=self.profiles,
            current=self.current,
        )

    def connect(self, profile):
        self.connect_calls.append(profile)
        return AttemptResult(
            profile=profile,
            status="SUCCESS",
            stage="DHCP",
            summary="synthetic activation success",
        )


class FakeCollector:
    def __init__(self):
        self.calls = 0

    def collect(self, timeout=5.0):
        self.calls += 1
        return snapshot()


class ConnectionCliTests(unittest.TestCase):
    def test_dry_run_has_no_activation_snapshot_or_diagnosis(self):
        adapter = FakeAdapter()
        collector = FakeCollector()
        with tempfile.TemporaryDirectory() as temporary:
            with (
                patch(
                    "whyfi.connection.cli.detect_connection_adapter",
                    return_value=adapter,
                ),
                patch("whyfi.connection.cli.detect_collector", return_value=collector),
                patch("whyfi.connection.cli.run_diagnosis") as diagnose,
            ):
                output = io.StringIO()
                with contextlib.redirect_stdout(output):
                    exit_code = main(
                        [
                            "connect",
                            "--ssid",
                            "ExampleCampus",
                            "--dry-run",
                            "--output-dir",
                            temporary,
                        ]
                    )
            self.assertEqual(exit_code, 0)
            self.assertEqual(adapter.connect_calls, [])
            self.assertEqual(collector.calls, 0)
            diagnose.assert_not_called()
            self.assertIn("Dry run only", output.getvalue())
            self.assertEqual(list(Path(temporary).iterdir()), [])

    def test_apply_success_writes_connection_and_diagnostic_reports(self):
        adapter = FakeAdapter()
        collector = FakeCollector()
        with tempfile.TemporaryDirectory() as temporary:
            with (
                patch(
                    "whyfi.connection.cli.detect_connection_adapter",
                    return_value=adapter,
                ),
                patch("whyfi.connection.cli.detect_collector", return_value=collector),
                patch(
                    "whyfi.connection.cli.run_diagnosis",
                    return_value=diagnostic_report(),
                ) as diagnose,
                patch("builtins.input", return_value="y") as confirm,
            ):
                output = io.StringIO()
                with contextlib.redirect_stdout(output):
                    exit_code = main(
                        [
                            "connect",
                            "--ssid",
                            "ExampleCampus",
                            "--apply",
                            "--output-dir",
                            temporary,
                        ]
                    )
            self.assertEqual(exit_code, 0)
            self.assertEqual(len(adapter.connect_calls), 1)
            self.assertEqual(collector.calls, 1)
            diagnose.assert_called_once()
            confirm.assert_called_once()
            connection_reports = list(
                Path(temporary).glob("*-connection/connection.json")
            )
            diagnostic_reports = list(Path(temporary).glob("*/report.json"))
            self.assertEqual(len(connection_reports), 1)
            self.assertEqual(len(diagnostic_reports), 1)
            data = json.loads(connection_reports[0].read_text(encoding="utf-8"))
            self.assertEqual(data["status"], "CONNECTED")

    def test_declined_attempt_cancels_without_activation_or_diagnosis(self):
        adapter = FakeAdapter()
        collector = FakeCollector()
        with tempfile.TemporaryDirectory() as temporary:
            with (
                patch(
                    "whyfi.connection.cli.detect_connection_adapter",
                    return_value=adapter,
                ),
                patch("whyfi.connection.cli.detect_collector", return_value=collector),
                patch("whyfi.connection.cli.run_diagnosis") as diagnose,
                patch("builtins.input", return_value="n"),
            ):
                with contextlib.redirect_stdout(io.StringIO()):
                    exit_code = main(
                        [
                            "connect",
                            "--ssid",
                            "ExampleCampus",
                            "--apply",
                            "--output-dir",
                            temporary,
                        ]
                    )
            self.assertEqual(exit_code, 130)
            self.assertEqual(adapter.connect_calls, [])
            self.assertEqual(collector.calls, 0)
            diagnose.assert_not_called()
            self.assertEqual(
                len(list(Path(temporary).glob("*-connection/connection.json"))), 1
            )

    def test_no_candidates_does_not_prompt_or_run_diagnosis(self):
        adapter = FakeAdapter(profiles=[])
        collector = FakeCollector()
        with tempfile.TemporaryDirectory() as temporary:
            with (
                patch(
                    "whyfi.connection.cli.detect_connection_adapter",
                    return_value=adapter,
                ),
                patch("whyfi.connection.cli.detect_collector", return_value=collector),
                patch("whyfi.connection.cli.run_diagnosis") as diagnose,
                patch("builtins.input") as confirm,
            ):
                with contextlib.redirect_stdout(io.StringIO()):
                    exit_code = main(
                        [
                            "connect",
                            "--ssid",
                            "ExampleCampus",
                            "--apply",
                            "--output-dir",
                            temporary,
                        ]
                    )
            self.assertEqual(exit_code, 1)
            confirm.assert_not_called()
            diagnose.assert_not_called()
            self.assertEqual(adapter.connect_calls, [])

    def test_probe_error_still_restores_and_writes_connection_report(self):
        previous = profile("PreviousNetwork")
        previous.ssid = "PreviousNetwork"
        candidate = profile("ExampleCampus")
        adapter = FakeAdapter(profiles=[candidate], current=previous)
        collector = FakeCollector()
        with tempfile.TemporaryDirectory() as temporary:
            with (
                patch(
                    "whyfi.connection.cli.detect_connection_adapter",
                    return_value=adapter,
                ),
                patch("whyfi.connection.cli.detect_collector", return_value=collector),
                patch(
                    "whyfi.connection.cli.run_diagnosis",
                    side_effect=OSError("synthetic probe error"),
                ),
                patch("builtins.input", side_effect=["y", "y"]),
            ):
                errors = io.StringIO()
                with (
                    contextlib.redirect_stdout(io.StringIO()),
                    contextlib.redirect_stderr(errors),
                ):
                    exit_code = main(
                        [
                            "connect",
                            "--ssid",
                            "ExampleCampus",
                            "--apply",
                            "--output-dir",
                            temporary,
                        ]
                    )
            self.assertEqual(exit_code, 2)
            self.assertEqual(
                [item.name for item in adapter.connect_calls],
                ["ExampleCampus", "PreviousNetwork"],
            )
            self.assertIn("synthetic probe error", errors.getvalue())
            reports = list(Path(temporary).glob("*-connection/connection.json"))
            self.assertEqual(len(reports), 1)
            data = json.loads(reports[0].read_text(encoding="utf-8"))
            self.assertEqual(data["restoration"]["status"], "SUCCESS")

    def test_password_argument_is_rejected(self):
        with (
            contextlib.redirect_stderr(io.StringIO()),
            self.assertRaises(SystemExit) as raised,
        ):
            main(
                [
                    "connect",
                    "--ssid",
                    "ExampleCampus",
                    "--password",
                    "synthetic-not-a-password",
                ]
            )
        self.assertEqual(raised.exception.code, 2)

    def test_apply_and_dry_run_are_mutually_exclusive(self):
        with (
            contextlib.redirect_stderr(io.StringIO()),
            self.assertRaises(SystemExit) as raised,
        ):
            main(
                [
                    "connect",
                    "--ssid",
                    "ExampleCampus",
                    "--apply",
                    "--dry-run",
                ]
            )
        self.assertEqual(raised.exception.code, 2)

    def test_attempt_cap_is_enforced_by_cli(self):
        with (
            contextlib.redirect_stderr(io.StringIO()),
            self.assertRaises(SystemExit) as raised,
        ):
            main(["connect", "--ssid", "ExampleCampus", "--max-attempts", "4"])
        self.assertEqual(raised.exception.code, 2)


if __name__ == "__main__":
    unittest.main()
