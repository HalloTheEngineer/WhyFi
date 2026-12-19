from pathlib import Path
import unittest

from whyfi.collectors.linux import LinuxCollector
from whyfi.collectors.windows import WindowsCollector
from whyfi.command import CommandResult

FIXTURES = Path(__file__).parent / "fixtures"


def fixture(name: str) -> str:
    return (FIXTURES / name).read_text(encoding="utf-8")


class FakeRunner:
    def __init__(self, platform: str) -> None:
        self.platform = platform
        self.calls: list[tuple[str, ...]] = []

    def __call__(self, args: list[str], timeout: float = 5.0) -> CommandResult:
        command = tuple(args)
        self.calls.append(command)
        output = ""
        if self.platform == "linux":
            if command[:2] == ("nmcli", "-t") and "status" in command:
                output = fixture("linux_nmcli_devices.txt")
            elif command[:2] == ("nmcli", "-t") and "list" in command:
                output = fixture("linux_nmcli_wifi.txt")
            elif command[:2] == ("nmcli", "-t") and "show" in command:
                output = chr(10).join(
                    [
                        "connection.id:ExampleCampus",
                        "connection.type:802-11-wireless",
                        "802-11-wireless.ssid:ExampleCampus",
                        "802-11-wireless-security.key-mgmt:wpa-eap",
                        "802-1x.eap:peap",
                        "802-1x.phase2-auth:mschapv2",
                        "802-1x.ca-cert:/etc/ssl/example-ca.pem",
                        "802-1x.domain-suffix-match:example.test",
                        "802-11-wireless-security.pmf:optional",
                    ]
                )
            elif command[:2] == ("iw", "dev") and len(command) == 2:
                output = fixture("linux_iw_dev.txt")
            elif command[:2] == ("iw", "dev"):
                output = fixture("linux_iw_link.txt")
            elif command[:3] == ("ip", "-json", "address"):
                output = fixture("linux_ip_address.json")
            elif command[:3] == ("ip", "-json", "route"):
                output = fixture("linux_ip_route.json")
            elif command[:4] == ("ip", "-json", "-6", "route"):
                output = "[]"
            elif command[:2] == ("resolvectl", "status"):
                output = fixture("linux_resolvectl.txt")
        else:
            if command[:3] == ("netsh", "wlan", "show") and "interfaces" in command:
                output = fixture("windows_netsh.txt")
            elif command[:3] == ("netsh", "wlan", "show") and "profiles" in command:
                output = chr(10).join(
                    [
                        "Security settings",
                        "    Authentication         : WPA2-Enterprise",
                        "    IEEE 802.1X authentication : enabled",
                        "    EAP type               : Microsoft: Protected EAP (PEAP)",
                    ]
                )
            elif command[:2] == ("ipconfig", "/all"):
                output = fixture("windows_ipconfig.txt")
            elif command[:2] == ("route", "print"):
                output = fixture("windows_route.txt")
        return CommandResult(
            args=command, returncode=0, stdout=output, stderr="", duration_ms=0.1
        )


class CollectorIntegrationTests(unittest.TestCase):
    def test_linux_snapshot_assembly(self) -> None:
        runner = FakeRunner("linux")
        snapshot = LinuxCollector(runner=runner).collect()
        self.assertEqual(snapshot.wifi["ssid"], "ExampleCampus")
        self.assertEqual(snapshot.wifi["eap"], "peap")
        self.assertEqual(snapshot.wifi["pmf"], "optional")
        self.assertIn("192.0.2.10/24", snapshot.ip["addresses"])
        self.assertEqual(snapshot.ip["gateways"], ["192.0.2.1"])
        self.assertIn("192.0.2.53", snapshot.dns["servers"])

    def test_windows_snapshot_assembly_without_key_clear(self) -> None:
        runner = FakeRunner("windows")
        snapshot = WindowsCollector(runner=runner).collect()
        self.assertEqual(snapshot.wifi["ssid"], "ExampleCampus")
        self.assertIn("Protected EAP", snapshot.wifi["eap"])
        self.assertEqual(snapshot.ip["addresses"], ["192.0.2.10"])
        self.assertEqual(snapshot.dns["servers"], ["192.0.2.53", "198.51.100.53"])
        self.assertFalse(
            any("key=clear" in argument for call in runner.calls for argument in call)
        )


if __name__ == "__main__":
    unittest.main()
