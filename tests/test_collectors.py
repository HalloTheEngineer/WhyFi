from pathlib import Path
import unittest

from whyfi.collectors.linux import (
    parse_ip_address_json,
    parse_ip_route_json,
    parse_iw_dev,
    parse_iw_link,
    parse_nmcli_devices,
    parse_nmcli_wifi,
    parse_resolv_conf,
    parse_resolvectl,
)
from whyfi.collectors.windows import (
    parse_ipconfig,
    parse_netsh_interfaces,
    parse_netsh_profile,
    parse_route_print,
)

FIXTURES = Path(__file__).parent / "fixtures"


def fixture(name: str) -> str:
    return (FIXTURES / name).read_text(encoding="utf-8")


class LinuxParserTests(unittest.TestCase):
    def test_nmcli_devices(self) -> None:
        rows = parse_nmcli_devices(fixture("linux_nmcli_devices.txt"))
        self.assertEqual(rows[0]["device"], "wlan0")
        self.assertEqual(rows[0]["state"], "connected")

    def test_nmcli_wifi_unescapes_colons(self) -> None:
        rows = parse_nmcli_wifi(fixture("linux_nmcli_wifi.txt"))
        self.assertEqual(rows[0]["ssid"], "ExampleCampus")
        self.assertEqual(rows[0]["bssid"], "02:00:00:00:00:10")
        self.assertEqual(rows[0]["channel"], "36")

    def test_iw_parsers(self) -> None:
        interfaces = parse_iw_dev(fixture("linux_iw_dev.txt"))
        self.assertEqual(interfaces[0]["interface"], "wlan0")
        self.assertEqual(interfaces[0]["ssid"], "ExampleCampus")
        link = parse_iw_link(fixture("linux_iw_link.txt"))
        self.assertEqual(link["state"], "connected")
        self.assertEqual(link["signal"], "-52 dBm")

    def test_ip_json_parsers(self) -> None:
        adapters, addresses = parse_ip_address_json(fixture("linux_ip_address.json"))
        self.assertEqual(adapters[0]["interface"], "wlan0")
        self.assertIn("192.0.2.10/24", addresses)
        routes = parse_ip_route_json(fixture("linux_ip_route.json"))
        self.assertEqual(routes[0]["destination"], "default")
        self.assertEqual(routes[0]["gateway"], "192.0.2.1")

    def test_dns_parsers(self) -> None:
        resolved = parse_resolvectl(fixture("linux_resolvectl.txt"))
        self.assertIn("192.0.2.53", resolved["servers"])
        self.assertEqual(resolved["search_domains"], ["example.test"])
        fallback = parse_resolv_conf("nameserver 192.0.2.53\nsearch example.test\n")
        self.assertEqual(fallback["servers"], ["192.0.2.53"])


class WindowsParserTests(unittest.TestCase):
    def test_netsh_parser(self) -> None:
        rows = parse_netsh_interfaces(fixture("windows_netsh.txt"))
        self.assertEqual(rows[0]["ssid"], "ExampleCampus")
        self.assertEqual(rows[0]["authentication"], "WPA2-Enterprise")
        self.assertEqual(rows[0]["state"], "connected")

    def test_netsh_profile_keeps_eap_but_not_secrets(self) -> None:
        profile = parse_netsh_profile("""Security settings
    Authentication         : WPA2-Enterprise
    IEEE 802.1X authentication : enabled
    EAP type               : Microsoft: Protected EAP (PEAP)
    Password               : do-not-store
""")
        self.assertEqual(profile["eap_type"], "Microsoft: Protected EAP (PEAP)")
        self.assertNotIn("password", profile)

    def test_ipconfig_parser(self) -> None:
        result = parse_ipconfig(fixture("windows_ipconfig.txt"))
        self.assertEqual(result["addresses"], ["192.0.2.10"])
        self.assertEqual(result["gateways"], ["192.0.2.1"])
        self.assertEqual(result["dns_servers"], ["192.0.2.53", "198.51.100.53"])

    def test_route_parser(self) -> None:
        routes = parse_route_print(fixture("windows_route.txt"))
        self.assertEqual(len(routes), 1)
        self.assertEqual(routes[0]["gateway"], "192.0.2.1")
        self.assertEqual(routes[0]["metric"], 25)


if __name__ == "__main__":
    unittest.main()
