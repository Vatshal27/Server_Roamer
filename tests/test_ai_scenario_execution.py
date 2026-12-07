import json
import tempfile
import unittest
from pathlib import Path

from serverroamer.automatic_response import run_security_test_interface


class AIScenarioExecutionTests(unittest.TestCase):

    def test_real_synthetic_scenarios(self):
        scenarios = (
            "detection_threshold",
            "allowlist_validation",
            "false_positive_check",
            "audit_integrity",
        )

        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)

            for scenario in scenarios:
                with self.subTest(scenario=scenario):
                    decision = root / "decision.json"
                    results = root / "results.json"

                    decision.write_text(json.dumps({
                        "schema_version": 1,
                        "scenario": scenario,
                    }))

                    result = run_security_test_interface(
                        decision, results
                    )

                    self.assertEqual(result["status"], "pass")
                    self.assertEqual(
                        result["execution_type"],
                        "synthetic_dry_run"
                    )
                    self.assertEqual(
                        json.loads(results.read_text()),
                        result
                    )

    def test_invalid_schema_versions(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)

            for version in (True, 1.0, "1", 0, 2):
                with self.subTest(version=version):
                    decision = root / "decision.json"
                    results = root / "results.json"

                    decision.write_text(json.dumps({
                        "schema_version": version,
                        "scenario": "detection_threshold",
                    }))

                    result = run_security_test_interface(
                        decision, results
                    )

                    self.assertEqual(result["status"], "fail")
                    self.assertEqual(
                        result["execution_type"],
                        "not_executed"
                    )

    def test_oversized_decision(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            decision = root / "decision.json"
            decision.write_bytes(b" " * 16385)

            result = run_security_test_interface(
                decision, root / "results.json"
            )

            self.assertEqual(result["status"], "fail")
            self.assertIn("16 KiB", result["errors"])


if __name__ == "__main__":
    unittest.main()
