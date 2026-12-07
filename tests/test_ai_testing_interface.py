from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from serverroamer.automatic_response import APPROVED_SCENARIOS, run_security_test_interface


class AITestInterfaceTests(unittest.TestCase):
    def test_registry_scenarios_return_observations_without_claiming_network_enforcement(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            for scenario in sorted(APPROVED_SCENARIOS):
                decision = root / f"{scenario}.json"
                results = root / f"{scenario}.results.json"
                decision.write_text(json.dumps({"schema_version": 1, "scenario": scenario}), encoding="utf-8")
                with mock.patch(
                    "serverroamer.automatic_response._execute_lab_scenario",
                    return_value=("synthetic_dry_run", {"expected": 1}, {"observed": 1}, True),
                ) as execute:
                    result = run_security_test_interface(decision, results)
                execute.assert_called_once_with(scenario, 60)
                self.assertEqual(result["status"], "pass")
                self.assertEqual(result["scenario"], scenario)
                self.assertEqual(json.loads(results.read_text())["actual_observations"], {"observed": 1})

    def test_invalid_decisions_never_execute_registry_code(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            cases = [
                b"{bad json",
                b'{"schema_version":1,"scenario":"unknown"}',
                b'{"schema_version":1,"scenario":"detection_threshold","command":"whoami"}',
                b'{"schema_version":1,"scenario":"detection_threshold","scenario":"audit_integrity"}',
            ]
            for index, content in enumerate(cases):
                decision, results = root / f"d{index}.json", root / f"r{index}.json"
                decision.write_bytes(content)
                with mock.patch("serverroamer.automatic_response._execute_lab_scenario") as execute:
                    record = run_security_test_interface(decision, results)
                self.assertEqual(record["status"], "fail")
                self.assertEqual(record["execution_type"], "not_executed")
                execute.assert_not_called()

    def test_timeout_or_runner_error_is_fail_and_not_synthesized_as_success(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            decision, results = Path(directory) / "decision.json", Path(directory) / "results.json"
            decision.write_text('{"schema_version":1,"scenario":"detection_threshold"}', encoding="utf-8")
            with mock.patch("serverroamer.automatic_response._run_lab_scenario_bounded", side_effect=TimeoutError("deadline")):
                record = run_security_test_interface(decision, results, timeout_seconds=5)
            self.assertEqual(record["status"], "fail")
            self.assertIsNone(record["actual_observations"])
            self.assertIn("deadline", str(record["errors"]))

    def test_block_expiration_requires_enough_budget_and_docker_failure_is_not_pass(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            decision, results = Path(directory) / "decision.json", Path(directory) / "results.json"
            decision.write_text('{"schema_version":1,"scenario":"block_expiration"}', encoding="utf-8")
            too_short = run_security_test_interface(decision, results, timeout_seconds=5)
            self.assertEqual(too_short["status"], "fail")
            with mock.patch("serverroamer.blocking_lab.run_namespace_blocking_smoke", side_effect=RuntimeError("Docker unavailable")):
                failed = run_security_test_interface(decision, results, timeout_seconds=20)
            self.assertEqual(failed["status"], "fail")
            self.assertIn("Docker unavailable", str(failed["errors"]))


if __name__ == "__main__":
    unittest.main()
