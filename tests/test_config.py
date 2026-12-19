import unittest

from whyfi.config import Config
from whyfi.targets import parse_target


class ConfigTests(unittest.TestCase):
    def test_target_url_normalization(self) -> None:
        target = parse_target("https://example.com:8443/a?b=c")
        self.assertEqual(target.host, "example.com")
        self.assertEqual(target.port, 8443)
        self.assertEqual(target.path, "/a?b=c")
        self.assertEqual(target.scheme_for_port(9443), "https")
        self.assertEqual(target.scheme_for_port(80), "http")

    def test_controls_must_be_a_collection(self) -> None:
        with self.assertRaises(ValueError):
            Config(target="example.com", controls="example.org")

    def test_public_ip_lookup_requires_https(self) -> None:
        with self.assertRaises(ValueError):
            Config(target="example.com", public_ip_url="http://ips.example.com/")

    def test_invalid_port_is_rejected(self) -> None:
        with self.assertRaises(ValueError):
            Config(target="example.com", ports=(70000,))


if __name__ == "__main__":
    unittest.main()
