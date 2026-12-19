from pathlib import Path
import subprocess
import unittest
from unittest.mock import patch

from whyfi.command import CommandResult, run_interactive
from whyfi.connection import (
    LinuxConnectionAdapter,
    UnsupportedConnectionAdapter,
    WindowsConnectionAdapter,
    detect_connection_adapter,
)
from whyfi.connection.models import WiFiProfile

FIXTURES = Path(__file__).parent / "fixtures"


def command_result(
    args, stdout="", stderr="", returncode=0, error=None, timed_out=False
):
    return CommandResult(
        args=tuple(args),
        returncode=None if error or timed_out else returncode,
        stdout=stdout,
        stderr=stderr,
        duration_ms=1.0,
        timed_out=timed_out,
        error=error,
    )


class FakeRunner:
    def __init__(self, handler):
        self.handler = handler
        self.calls = []

    def __call__(self, args, timeout=5.0):
        command = tuple(args)
        self.calls.append(command)
        return self.handler(command)


def linux_profile():
    return WiFiProfile(
        name="ExampleCampus",
        profile_id="uuid-1",
        ssid="ExampleCampus",
        platform="linux",
    )


def windows_profile():
    return WiFiProfile(
        name="ExampleCampus",
        ssid="ExampleCampus",
        platform="windows",
        interface="Wi-Fi",
    )


class LinuxAdapterTests(unittest.TestCase):
    def test_inventory_reads_existing_profiles_without_secrets(self):
        def handler(args):
            if args == ("nmcli", "-t", "-f", "NAME,UUID,TYPE", "con", "show"):
                return command_result(
                    args,
                    """ExampleCampus:uuid-1:802-11-wireless
OtherNetwork:uuid-2:802-11-wireless
Wired:uuid-3:802-3-ethernet
""",
                )
            if "--active" in args:
                return command_result(
                    args, "ExampleCampus:uuid-1:802-11-wireless:wlan0" + chr(10)
                )
            if args[-1] == "uuid-1":
                return command_result(
                    args,
                    """connection.id:ExampleCampus
connection.uuid:uuid-1
connection.type:802-11-wireless
802-11-wireless.ssid:ExampleCampus
802-11-wireless-security.key-mgmt:wpa-eap
802-1x.eap:peap
802-1x.phase2-auth:mschapv2
802-1x.ca-cert:/etc/ssl/example-ca.pem
802-1x.domain-suffix-match:example.test
802-1x.password:do-not-store
""",
                )
            if args[-1] == "uuid-2":
                return command_result(
                    args,
                    """connection.id:OtherNetwork
connection.uuid:uuid-2
connection.type:802-11-wireless
802-11-wireless.ssid:OtherNetwork
802-11-wireless-security.key-mgmt:wpa-psk
""",
                )
            raise AssertionError(f"unexpected command: {args}")

        runner = FakeRunner(handler)
        inventory = LinuxConnectionAdapter(runner=runner).inventory()
        self.assertEqual(len(inventory.profiles), 2)
        first = inventory.profiles[0]
        self.assertEqual(first.ssid, "ExampleCampus")
        self.assertEqual(first.eap, "peap")
        self.assertEqual(first.phase2_auth, "mschapv2")
        self.assertEqual(inventory.current.profile_id, "uuid-1")
        self.assertEqual(inventory.current.interface, "wlan0")
        self.assertNotIn("do-not-store", repr(inventory.profiles))
        for call in runner.calls:
            self.assertNotIn("--show-secrets", call)
            self.assertFalse(any("password" in argument.lower() for argument in call))

    def test_preflight_missing_profile_is_local_incompatibility(self):
        def handler(args):
            return command_result(
                args,
                stderr="Error: Unknown connection",
                returncode=1,
            )

        result = LinuxConnectionAdapter(runner=FakeRunner(handler)).preflight(
            linux_profile()
        )
        self.assertEqual(result.status, "LOCAL_INCOMPATIBLE")
        self.assertEqual(result.stage, "PREFLIGHT")
        self.assertTrue(result.continue_allowed)

    def test_preflight_without_wifi_device_is_local_incompatibility(self):
        def handler(args):
            if args[-1] == "uuid-1":
                return command_result(args, "connection.uuid:uuid-1" + chr(10))
            return command_result(args, "eth0:ethernet:connected" + chr(10))

        result = LinuxConnectionAdapter(runner=FakeRunner(handler)).preflight(
            linux_profile()
        )
        self.assertEqual(result.status, "LOCAL_INCOMPATIBLE")
        self.assertTrue(result.continue_allowed)

    def test_connect_uses_nmcli_ask_without_password_arguments(self):
        interactive = FakeRunner(lambda args: command_result(args))
        adapter = LinuxConnectionAdapter(interactive_runner=interactive)
        result = adapter.connect(linux_profile())
        self.assertEqual(result.status, "SUCCESS")
        self.assertEqual(
            interactive.calls[0],
            ("nmcli", "--ask", "con", "up", "uuid", "uuid-1"),
        )
        self.assertFalse(
            any("password" in item.lower() for item in interactive.calls[0])
        )

    def test_connect_failure_is_ambiguous_and_stops(self):
        interactive = FakeRunner(lambda args: command_result(args, returncode=1))
        result = LinuxConnectionAdapter(interactive_runner=interactive).connect(
            linux_profile()
        )
        self.assertEqual(result.status, "AMBIGUOUS")
        self.assertFalse(result.continue_allowed)

    def test_connect_timeout_stops(self):
        interactive = FakeRunner(lambda args: command_result(args, timed_out=True))
        result = LinuxConnectionAdapter(interactive_runner=interactive).connect(
            linux_profile()
        )
        self.assertEqual(result.status, "TIMEOUT")
        self.assertFalse(result.continue_allowed)

    def test_interactive_runner_does_not_capture_terminal_streams(self):
        completed = subprocess.CompletedProcess(args=["nmcli"], returncode=0)
        with patch("whyfi.command.subprocess.run", return_value=completed) as run:
            result = run_interactive(["nmcli", "--ask", "con", "up"], timeout=12)
        self.assertEqual(result.returncode, 0)
        kwargs = run.call_args.kwargs
        self.assertNotIn("capture_output", kwargs)
        self.assertNotIn("stdin", kwargs)
        self.assertNotIn("stdout", kwargs)
        self.assertNotIn("stderr", kwargs)
        self.assertFalse(kwargs["shell"])
        self.assertEqual(kwargs["timeout"], 12)


class WindowsAdapterTests(unittest.TestCase):
    def test_inventory_uses_existing_profiles_without_key_clear(self):
        def handler(args):
            if args == ("netsh", "wlan", "show", "interfaces"):
                return command_result(
                    args,
                    (FIXTURES / "windows_netsh.txt").read_text(encoding="utf-8"),
                )
            if args == ("netsh", "wlan", "show", "profiles"):
                return command_result(
                    args,
                    """Profiles on interface Wi-Fi:

User profiles
-------------
    All User Profile     : ExampleCampus
    Per User Profile     : OtherNetwork
""",
                )
            if (
                "show" in args
                and "profiles" in args
                and any(item.startswith("name=") for item in args)
            ):
                name = next(
                    item.split("=", 1)[1] for item in args if item.startswith("name=")
                )
                return command_result(
                    args,
                    f"""Connectivity settings
    SSID name            : {name}
Security settings
    Authentication       : WPA2-Enterprise
    IEEE 802.1X authentication : enabled
    EAP type             : Microsoft: Protected EAP (PEAP)
    Password             : do-not-store
""",
                )
            raise AssertionError(f"unexpected command: {args}")

        runner = FakeRunner(handler)
        inventory = WindowsConnectionAdapter(runner=runner).inventory()
        self.assertEqual(len(inventory.profiles), 2)
        self.assertEqual(inventory.profiles[0].ssid, "ExampleCampus")
        self.assertIn("Protected EAP", inventory.profiles[0].eap)
        self.assertEqual(inventory.current.name, "ExampleCampus")
        self.assertIn("Protected EAP", inventory.current.eap)
        self.assertNotIn("do-not-store", repr(inventory.profiles))
        for call in runner.calls:
            self.assertFalse(any("key=clear" in argument for argument in call))
            self.assertFalse(any("password" in argument.lower() for argument in call))

    def test_connect_uses_saved_profile_only(self):
        runner = FakeRunner(lambda args: command_result(args))
        result = WindowsConnectionAdapter(runner=runner).connect(windows_profile())
        self.assertEqual(result.status, "SUCCESS")
        self.assertEqual(
            runner.calls[0],
            (
                "netsh",
                "wlan",
                "connect",
                "name=ExampleCampus",
                "interface=Wi-Fi",
            ),
        )
        self.assertFalse(any("password" in item.lower() for item in runner.calls[0]))

    def test_local_profile_failure_can_continue(self):
        runner = FakeRunner(
            lambda args: command_result(
                args,
                stderr="There is no profile configured on the system",
                returncode=1,
            )
        )
        result = WindowsConnectionAdapter(runner=runner).connect(windows_profile())
        self.assertEqual(result.status, "LOCAL_INCOMPATIBLE")
        self.assertEqual(result.stage, "PREFLIGHT")
        self.assertTrue(result.continue_allowed)

    def test_authentication_failure_stops(self):
        runner = FakeRunner(
            lambda args: command_result(
                args,
                stderr="Authentication failed",
                returncode=1,
            )
        )
        result = WindowsConnectionAdapter(runner=runner).connect(windows_profile())
        self.assertEqual(result.status, "AUTH_REJECTED")
        self.assertEqual(result.stage, "AUTHENTICATION")
        self.assertFalse(result.continue_allowed)

    def test_ambiguous_failure_stops(self):
        runner = FakeRunner(
            lambda args: command_result(
                args,
                stderr="The connection was not successful",
                returncode=1,
            )
        )
        result = WindowsConnectionAdapter(runner=runner).connect(windows_profile())
        self.assertEqual(result.status, "AMBIGUOUS")
        self.assertFalse(result.continue_allowed)

    def test_generic_element_not_found_is_not_assumed_preflight(self):
        runner = FakeRunner(
            lambda args: command_result(
                args,
                stderr="Element not found",
                returncode=1,
            )
        )
        result = WindowsConnectionAdapter(runner=runner).connect(windows_profile())
        self.assertEqual(result.status, "AMBIGUOUS")
        self.assertFalse(result.continue_allowed)

    def test_timeout_stops(self):
        runner = FakeRunner(lambda args: command_result(args, timed_out=True))
        result = WindowsConnectionAdapter(runner=runner).connect(windows_profile())
        self.assertEqual(result.status, "TIMEOUT")
        self.assertFalse(result.continue_allowed)


class DetectionTests(unittest.TestCase):
    def test_unsupported_platform(self):
        adapter = detect_connection_adapter("plan9")
        self.assertIsInstance(adapter, UnsupportedConnectionAdapter)
        self.assertTrue(adapter.inventory().warnings)


if __name__ == "__main__":
    unittest.main()
