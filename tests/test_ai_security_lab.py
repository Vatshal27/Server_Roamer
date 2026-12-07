import unittest

from serverroamer.ai_security_lab import (
    SCENARIOS,
    run_scenario,
)


class AISecurityLabTests(unittest.TestCase):

    def test_auth_boundary(self):
        self.check("auth_boundary_validation")

    def test_duplicate_events(self):
        self.check("duplicate_event_validation")

    def test_http_detection(self):
        self.check("http_detection_validation")

    def test_listener(self):
        self.check("listener_validation")

    def test_memory_pressure(self):
        self.check("memory_pressure_validation")

    def test_storage_pressure(self):
        self.check("storage_pressure_validation")

    def test_collector_failure(self):
        self.check("collector_failure_validation")

    def test_cooldown(self):
        self.check("cooldown_validation")

    def test_unknown_scenario(self):
        with self.assertRaises(ValueError):
            run_scenario("unknown")

    def check(self, scenario):
        self.assertIn(scenario, SCENARIOS)
        result = run_scenario(scenario)
        self.assertEqual(result["status"], "pass", result)
        self.assertEqual(
            result["execution_type"],
            "synthetic_dry_run",
        )


if __name__ == "__main__":
    unittest.main()
