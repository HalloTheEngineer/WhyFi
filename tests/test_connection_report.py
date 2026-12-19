import json
import tempfile
import unittest

from whyfi.connection.models import (
    AttemptResult,
    ConnectionPlan,
    ConnectionResult,
    WiFiProfile,
)
from whyfi.connection.report import (
    connection_data,
    render_connection_markdown,
    render_connection_plan,
    write_connection_report,
)
from whyfi.models import NetworkSnapshot


def result():
    profile = WiFiProfile(
        name="ExampleProfile",
        profile_id="uuid-sensitive",
        ssid="ExampleCampus",
        platform="test",
        interface="wlan0",
        security="wpa-eap",
        eap="peap",
        match_basis="ssid",
        details={
            "ca_cert": "/etc/ssl/example-ca.pem",
            "password": "do-not-store",
        },
    )
    plan = ConnectionPlan(
        requested_ssid="ExampleCampus",
        platform="test",
        current=None,
        candidates=[profile],
        warnings=["synthetic warning"],
    )
    attempt = AttemptResult(
        profile=profile,
        status="SUCCESS",
        stage="IP_READY",
        summary="synthetic success",
    )
    return ConnectionResult(
        plan=plan,
        status="CONNECTED",
        stage="IP_READY",
        summary="synthetic connected",
        attempts=[attempt],
        selected_profile=profile,
        snapshot=NetworkSnapshot(
            wifi={"state": "connected", "ssid": "ExampleCampus"},
            ip={"addresses": ["192.0.2.10/24"], "gateways": ["192.0.2.1"]},
            dns={"servers": ["192.0.2.53"]},
        ),
        connection_touched=True,
        warnings=["ExampleProfile uuid-sensitive failed"],
        generated_at="2026-01-01T00:00:00+00:00",
    )


class ConnectionReportTests(unittest.TestCase):
    def test_plan_shows_confirmation_details(self):
        rendered = render_connection_plan(
            result().plan,
            "example.com",
            ["example.org"],
            2,
        )
        self.assertIn("ExampleCampus", rendered)
        self.assertIn("Maximum attempts: 2", rendered)
        self.assertIn("per-attempt confirmation", rendered)

    def test_markdown_redacts_identifiers_and_secrets(self):
        rendered = render_connection_markdown(result())
        self.assertNotIn("ExampleCampus", rendered)
        self.assertNotIn("ExampleProfile", rendered)
        self.assertNotIn("uuid-sensitive", rendered)
        self.assertNotIn("192.0.2.10", rendered)
        self.assertNotIn("do-not-store", rendered)
        self.assertIn("<redacted>", rendered)

    def test_short_identifier_is_redacted_only_at_boundaries(self):
        connection = result()
        connection.plan.candidates[0].name = "X"
        connection.warnings = ["X failed xylophone"]
        data = connection_data(connection)
        self.assertEqual(data["warnings"], ["<redacted> failed xylophone"])

    def test_sensitive_report_still_redacts_secrets(self):
        rendered = render_connection_markdown(result(), include_sensitive=True)
        self.assertIn("ExampleCampus", rendered)
        self.assertIn("ExampleProfile", rendered)
        self.assertNotIn("do-not-store", rendered)

    def test_report_files_round_trip_and_redact(self):
        with tempfile.TemporaryDirectory() as temporary:
            json_path, markdown_path = write_connection_report(
                result(),
                temporary,
                "test connection",
            )
            self.assertTrue(json_path.is_file())
            self.assertTrue(markdown_path.is_file())
            raw = json_path.read_text(encoding="utf-8")
            self.assertNotIn("ExampleCampus", raw)
            self.assertNotIn("uuid-sensitive", raw)
            self.assertNotIn("do-not-store", raw)
            data = json.loads(raw)
            self.assertEqual(data["status"], "CONNECTED")
            self.assertEqual(data["stage"], "IP_READY")
            self.assertEqual(data["attempts"][0]["status"], "SUCCESS")


if __name__ == "__main__":
    unittest.main()
