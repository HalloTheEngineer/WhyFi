import socket
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import unittest

from whyfi.probes.connectivity import probe_tcp
from whyfi.probes.dns import probe_dns
from whyfi.probes.http_tls import probe_http
from whyfi.probes.portal import probe_portal
from whyfi.targets import parse_target


class Handler(BaseHTTPRequestHandler):
    def do_GET(self) -> None:
        if self.path == "/blocked":
            body = b"Request blocked by policy"
            self.send_response(403)
        else:
            body = b"local test response"
            self.send_response(200)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, format: str, *args: object) -> None:
        return


class ProbeTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        cls.port = cls.server.server_address[1]
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()

    @classmethod
    def tearDownClass(cls) -> None:
        cls.server.shutdown()
        cls.server.server_close()
        cls.thread.join(timeout=2)

    def test_dns_success_and_failure(self) -> None:
        def resolver(host: str, port: int, type: int):
            return [(socket.AF_INET, type, 6, "", ("192.0.2.10", port))]

        result = probe_dns(parse_target("example.com"), resolver=resolver)
        self.assertEqual(result.status, "PASS")
        self.assertEqual(result.details["addresses"], ["192.0.2.10"])

        def failing_resolver(host: str, port: int, type: int):
            raise socket.gaierror("synthetic failure")

        failed = probe_dns(parse_target("example.com"), resolver=failing_resolver)
        self.assertEqual(failed.status, "FAIL")
        self.assertEqual(failed.details["error_type"], "gaierror")

    def test_local_tcp_and_http(self) -> None:
        target = parse_target(f"http://127.0.0.1:{self.port}/")
        tcp = probe_tcp(target, self.port, timeout=2)
        self.assertEqual(tcp.status, "PASS")
        http = probe_http(target, timeout=2)
        self.assertEqual(http.status, "PASS")
        self.assertEqual(http.details["status_code"], 200)
        self.assertIn("local test response", http.details["body_excerpt"])

    def test_block_page_indicator(self) -> None:
        target = parse_target(f"http://127.0.0.1:{self.port}/blocked")
        http = probe_http(target, timeout=2)
        self.assertEqual(http.status, "WARN")
        portal = probe_portal([http])
        self.assertEqual(portal.status, "WARN")
        self.assertTrue(portal.details["indicators"])


if __name__ == "__main__":
    unittest.main()
