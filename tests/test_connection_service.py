from dataclasses import replace
import unittest

from whyfi.connection.base import ConnectionAdapter
from whyfi.connection.models import (
    AttemptResult,
    ProfileInventory,
    WiFiProfile,
)
from whyfi.connection.service import ConnectionService, assess_snapshot
from whyfi.models import NetworkSnapshot


def profile(
    name: str, ssid: str | None = "ExampleCampus", profile_id: str = ""
) -> WiFiProfile:
    return WiFiProfile(
        name=name,
        ssid=ssid,
        profile_id=profile_id or name,
        platform="test",
        security="test-security",
    )


def attempt(profile: WiFiProfile, status: str, stage: str) -> AttemptResult:
    return AttemptResult(
        profile=profile,
        status=status,
        stage=stage,
        summary=f"synthetic {status}",
    )


def snapshot(addresses: bool = True) -> NetworkSnapshot:
    return NetworkSnapshot(
        wifi={"state": "connected"},
        ip={
            "addresses": ["192.0.2.10/24"] if addresses else [],
            "gateways": ["192.0.2.1"] if addresses else [],
        },
        dns={"servers": ["192.0.2.53"] if addresses else []},
    )


class FakeAdapter(ConnectionAdapter):
    platform = "test"

    def __init__(self, profiles, current=None):
        self.profiles = profiles
        self.current = current
        self.connect_calls = []
        self.preflight_handler = None
        self.connect_handler = None

    def inventory(self):
        return ProfileInventory(
            platform=self.platform,
            profiles=self.profiles,
            current=self.current,
        )

    def preflight(self, profile):
        if self.preflight_handler:
            return self.preflight_handler(profile)
        return None

    def connect(self, profile):
        self.connect_calls.append(profile)
        if self.connect_handler:
            result = self.connect_handler(profile)
            return replace(result, profile=profile)
        return attempt(profile, "SUCCESS", "DHCP")


class ConnectionServiceTests(unittest.TestCase):
    def test_plan_filters_and_ranks_without_activation(self):
        current = profile("current", profile_id="current-id")
        adapter = FakeAdapter(
            [
                profile("other", ssid="OtherNetwork"),
                profile("alpha", profile_id="alpha-id"),
                current,
                profile("ExampleCampus", ssid=None, profile_id="fallback-id"),
            ],
            current=current,
        )
        service = ConnectionService(adapter)
        plan = service.build_plan("ExampleCampus")
        self.assertEqual(
            [item.name for item in plan.candidates],
            ["current", "alpha", "ExampleCampus"],
        )
        self.assertEqual(plan.candidates[-1].match_basis, "profile-name")
        self.assertTrue(plan.warnings)
        self.assertEqual(adapter.connect_calls, [])

    def test_profile_filter_is_applied(self):
        adapter = FakeAdapter([profile("alpha"), profile("beta")])
        plan = ConnectionService(adapter).build_plan(
            "ExampleCampus", profile_filter="beta"
        )
        self.assertEqual([item.name for item in plan.candidates], ["beta"])

    def test_declined_confirmation_cancels_without_activation(self):
        candidate = profile("alpha")
        adapter = FakeAdapter([candidate])
        result = ConnectionService(adapter).execute(
            ConnectionService(adapter).build_plan("ExampleCampus"),
            confirm=lambda prompt: False,
        )
        self.assertEqual(result.status, "CANCELLED")
        self.assertFalse(result.connection_touched)
        self.assertEqual(adapter.connect_calls, [])

    def test_success_with_ip_snapshot(self):
        candidate = profile("alpha")
        adapter = FakeAdapter([candidate])
        service = ConnectionService(adapter, snapshot_provider=snapshot)
        result = service.execute(
            service.build_plan("ExampleCampus"),
            confirm=lambda prompt: True,
        )
        self.assertEqual(result.status, "CONNECTED")
        self.assertEqual(result.stage, "IP_READY")
        self.assertEqual(result.selected_profile.name, candidate.name)
        self.assertEqual(result.attempts[0].stage, "IP_READY")
        self.assertEqual(len(adapter.connect_calls), 1)

    def test_success_without_ip_stops_sequence(self):
        adapter = FakeAdapter([profile("alpha"), profile("beta")])
        service = ConnectionService(
            adapter,
            snapshot_provider=lambda: snapshot(addresses=False),
        )
        result = service.execute(
            service.build_plan("ExampleCampus"),
            max_attempts=3,
            confirm=lambda prompt: True,
        )
        self.assertEqual(result.status, "FAILED")
        self.assertEqual(result.stage, "DHCP")
        self.assertIsNotNone(result.selected_profile)
        self.assertEqual(len(adapter.connect_calls), 1)

    def test_preflight_local_incompatibility_allows_next_profile(self):
        first = profile("alpha")
        second = profile("beta")
        adapter = FakeAdapter([first, second])

        def preflight(candidate):
            if candidate.name == first.name:
                return attempt(candidate, "LOCAL_INCOMPATIBLE", "PREFLIGHT")
            return None

        adapter.preflight_handler = preflight
        service = ConnectionService(adapter, snapshot_provider=snapshot)
        confirmations = []
        result = service.execute(
            service.build_plan("ExampleCampus"),
            max_attempts=2,
            confirm=lambda prompt: confirmations.append(prompt) or True,
        )
        self.assertEqual(result.status, "CONNECTED")
        self.assertEqual(result.selected_profile.name, second.name)
        self.assertEqual(len(result.attempts), 2)
        self.assertEqual(len(confirmations), 1)
        self.assertEqual([item.name for item in adapter.connect_calls], [second.name])

    def test_local_connect_failure_requires_new_confirmation(self):
        first = profile("alpha")
        second = profile("beta")
        adapter = FakeAdapter([first, second])
        adapter.connect_handler = lambda candidate: (
            attempt(candidate, "LOCAL_INCOMPATIBLE", "PREFLIGHT")
            if candidate.name == first.name
            else attempt(candidate, "SUCCESS", "DHCP")
        )
        service = ConnectionService(adapter, snapshot_provider=snapshot)
        confirmations = []
        result = service.execute(
            service.build_plan("ExampleCampus"),
            max_attempts=2,
            confirm=lambda prompt: confirmations.append(prompt) or True,
        )
        self.assertEqual(result.status, "CONNECTED")
        self.assertEqual(len(confirmations), 2)
        self.assertEqual(
            [item.name for item in adapter.connect_calls],
            [first.name, second.name],
        )

    def test_authentication_rejection_stops_sequence(self):
        adapter = FakeAdapter([profile("alpha"), profile("beta")])
        adapter.connect_handler = lambda candidate: attempt(
            candidate, "AUTH_REJECTED", "AUTHENTICATION"
        )
        service = ConnectionService(adapter, snapshot_provider=snapshot)
        result = service.execute(
            service.build_plan("ExampleCampus"),
            max_attempts=3,
            confirm=lambda prompt: True,
        )
        self.assertEqual(result.status, "FAILED")
        self.assertEqual(result.stage, "AUTHENTICATION")
        self.assertEqual(len(adapter.connect_calls), 1)

    def test_ambiguous_failure_stops_sequence(self):
        adapter = FakeAdapter([profile("alpha"), profile("beta")])
        adapter.connect_handler = lambda candidate: attempt(
            candidate, "AMBIGUOUS", "UNKNOWN"
        )
        service = ConnectionService(adapter, snapshot_provider=snapshot)
        result = service.execute(
            service.build_plan("ExampleCampus"),
            max_attempts=3,
            confirm=lambda prompt: True,
        )
        self.assertEqual(result.status, "UNKNOWN")
        self.assertEqual(len(adapter.connect_calls), 1)

    def test_timeout_stops_sequence(self):
        adapter = FakeAdapter([profile("alpha"), profile("beta")])
        adapter.connect_handler = lambda candidate: attempt(
            candidate, "TIMEOUT", "UNKNOWN"
        )
        service = ConnectionService(adapter, snapshot_provider=snapshot)
        result = service.execute(
            service.build_plan("ExampleCampus"),
            max_attempts=3,
            confirm=lambda prompt: True,
        )
        self.assertEqual(result.status, "FAILED")
        self.assertEqual(result.stage, "UNKNOWN")
        self.assertEqual(len(adapter.connect_calls), 1)

    def test_attempt_cap_and_validation(self):
        profiles = [profile("alpha"), profile("beta"), profile("gamma")]
        adapter = FakeAdapter(profiles)
        adapter.preflight_handler = lambda candidate: attempt(
            candidate, "LOCAL_INCOMPATIBLE", "PREFLIGHT"
        )
        service = ConnectionService(adapter)
        result = service.execute(
            service.build_plan("ExampleCampus"),
            max_attempts=2,
            confirm=lambda prompt: True,
        )
        self.assertEqual(len(result.attempts), 2)
        self.assertEqual(adapter.connect_calls, [])
        for invalid in (0, 4, -1, True, 1.5):
            with self.subTest(invalid=invalid), self.assertRaises(ValueError):
                service.execute(
                    service.build_plan("ExampleCampus"),
                    max_attempts=invalid,
                    confirm=lambda prompt: True,
                )

    def test_no_candidates_is_unsupported(self):
        adapter = FakeAdapter([])
        service = ConnectionService(adapter)
        result = service.execute(
            service.build_plan("ExampleCampus"),
            confirm=lambda prompt: True,
        )
        self.assertEqual(result.status, "UNSUPPORTED")
        self.assertFalse(result.connection_touched)

    def test_snapshot_error_returns_unknown(self):
        adapter = FakeAdapter([profile("alpha")])

        def broken_snapshot():
            raise OSError("synthetic snapshot error")

        service = ConnectionService(adapter, snapshot_provider=broken_snapshot)
        result = service.execute(
            service.build_plan("ExampleCampus"),
            confirm=lambda prompt: True,
        )
        self.assertEqual(result.status, "UNKNOWN")
        self.assertIsNotNone(result.selected_profile)
        self.assertTrue(
            any("synthetic snapshot error" in item for item in result.warnings)
        )

    def test_restore_requires_confirmation(self):
        previous = profile("previous")
        candidate = profile("candidate")
        adapter = FakeAdapter([candidate], current=previous)
        service = ConnectionService(adapter, snapshot_provider=snapshot)
        plan = service.build_plan("ExampleCampus")
        result = service.execute(plan, confirm=lambda prompt: True)
        service.restore_previous(plan, result, lambda prompt: False)
        self.assertTrue(result.restore_declined)
        self.assertEqual(
            [item.name for item in adapter.connect_calls], [candidate.name]
        )

        second_adapter = FakeAdapter([candidate], current=previous)
        second_service = ConnectionService(second_adapter, snapshot_provider=snapshot)
        second_plan = second_service.build_plan("ExampleCampus")
        second_result = second_service.execute(second_plan, confirm=lambda prompt: True)
        second_service.restore_previous(second_plan, second_result, lambda prompt: True)
        self.assertEqual(
            [item.name for item in second_adapter.connect_calls],
            [candidate.name, previous.name],
        )
        self.assertIsNotNone(second_result.restoration)

    def test_restore_not_offered_without_state_change(self):
        previous = profile("previous")
        candidate = profile("candidate")
        adapter = FakeAdapter([candidate], current=previous)
        service = ConnectionService(adapter, snapshot_provider=snapshot)
        plan = service.build_plan("ExampleCampus")
        result = service.execute(plan, confirm=lambda prompt: False)
        service.restore_previous(plan, result, lambda prompt: True)
        self.assertFalse(result.restore_declined)
        self.assertEqual(adapter.connect_calls, [])

    def test_snapshot_assessment(self):
        stage, warnings = assess_snapshot(
            NetworkSnapshot(
                wifi={"state": "connected"},
                ip={"addresses": ["192.0.2.10/24"], "gateways": []},
                dns={"servers": []},
            )
        )
        self.assertEqual(stage, "IP_READY")
        self.assertEqual(len(warnings), 2)
        stage, _ = assess_snapshot(snapshot(addresses=False))
        self.assertEqual(stage, "DHCP")
        stage, _ = assess_snapshot(NetworkSnapshot())
        self.assertEqual(stage, "AUTHENTICATION")


if __name__ == "__main__":
    unittest.main()
