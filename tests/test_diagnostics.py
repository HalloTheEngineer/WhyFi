from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
import tempfile
from threading import Thread
import unittest

from whyfi.config import Config
from whyfi.diagnostics import run_diagnosis
from whyfi.models import NetworkSnapshot
from whyfi.reporters.json_report import load_report
from whyfi.reporters.output import write_reports


class Handler(BaseHTTPRequestHandler):
    def do_GET(self) -> None:
        body = b"loopback integration"
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, format: str, *args: object) -> None:
        return


class StubCollector:
    def collect(self, timeout: float = 5.0) -> NetworkSnapshot:
        return NetworkSnapshot(
            system={"os": "Linux"},
            wifi={"state": "connected"},
            ip={"addresses": ["192.0.2.10/24"], "gateways": []},
            dns={"servers": ["192.0.2.53"]},
        )


class DiagnosticsTests(unittest.TestCase):
    def test_full_loopback_run_and_reports(self) -> None:
        server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        thread = Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            port = server.server_address[1]
            config = Config(
                target=f"http://127.0.0.1:{port}/",
                controls=(),
                ports=(port,),
                label="loopback-test",
                timeout=2,
            )
            report = run_diagnosis(config, collector=StubCollector())
            statuses = {check.check_id: check.status for check in report.checks}
            self.assertEqual(statuses[f"tcp:127.0.0.1:{port}"], "PASS")
            self.assertEqual(statuses[f"http:127.0.0.1:{port}"], "PASS")
            self.assertIn(
                "no-failure-observed",
                {finding.finding_id for finding in report.findings},
            )
            with tempfile.TemporaryDirectory() as temporary:
                json_path, markdown_path = write_reports(report, temporary)
                self.assertTrue(Path(markdown_path).is_file())
                self.assertEqual(load_report(json_path).target, config.target)
        finally:
            server.shutdown()
            server.server_close()
            thread.join(timeout=2)


if __name__ == "__main__":
    unittest.main()
