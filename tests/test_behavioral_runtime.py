import os
import random
import tempfile
import unittest

from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from serverroamer.behavioral_runtime import (
    BehavioralRuntime,
    correlate,
    load_baseline,
    save_baseline,
)
from serverroamer.behavioral_integration import evaluate_behavior


class BehavioralRuntimeTests(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        rng = random.Random(42)

        cls.samples = [
            {
                "authentication_failures": rng.randint(0, 3),
                "http_requests": rng.randint(10, 80),
                "unique_source_ips": rng.randint(1, 10),
                "listening_ports": rng.randint(3, 5),
                "memory_usage_percent": rng.uniform(30, 50),
                "disk_usage_percent": rng.uniform(40, 50),
            }
            for _ in range(200)
        ]

    def test_baseline_persistence(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "baseline.json"

            save_baseline(path, self.samples, approved=True)

            detector = load_baseline(path)

            self.assertTrue(detector.trained)
            self.assertEqual(path.stat().st_mode & 0o777, 0o600)

    def test_unapproved_baseline(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "baseline.json"

            with self.assertRaises(PermissionError):
                save_baseline(path, self.samples)

            self.assertFalse(path.exists())

    def test_unsafe_baseline_permissions(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "baseline.json"

            save_baseline(path, self.samples, approved=True)
            path.chmod(0o644)

            with self.assertRaises(PermissionError):
                load_baseline(path)

    def test_symlink_baseline(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "baseline.json"
            link = Path(directory) / "link.json"

            save_baseline(path, self.samples, approved=True)
            link.symlink_to(path)

            with self.assertRaises(OSError):
                load_baseline(link)

    def test_anomaly_correlation(self):
        alerts = [
            SimpleNamespace(kind="authentication_burst")
        ]

        result = correlate({"anomaly": True}, alerts)

        self.assertTrue(result["corroborated"])
        self.assertEqual(result["severity"], "high")
        self.assertFalse(result["execution_authorized"])

    def test_uncorroborated_anomaly(self):
        result = correlate({"anomaly": True}, [])

        self.assertFalse(result["corroborated"])
        self.assertEqual(result["severity"], "medium")
        self.assertFalse(result["execution_authorized"])

    def test_degraded_collection(self):
        runtime = BehavioralRuntime("/nonexistent/baseline")

        result = runtime.evaluate(
            [],
            [],
            collection_ok=False,
            auth_complete=True,
            http_complete=True,
            sockets_complete=True,
        )

        self.assertEqual(result["status"], "unavailable")
        self.assertEqual(result["reason"], "collection_degraded")

    def test_missing_baseline(self):
        runtime = BehavioralRuntime("/nonexistent/baseline")

        result = runtime.evaluate(
            [],
            [],
            collection_ok=True,
            auth_complete=True,
            http_complete=True,
            sockets_complete=True,
        )

        self.assertEqual(result["status"], "unavailable")

    def test_runtime_analysis(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "baseline.json"

            save_baseline(path, self.samples, approved=True)

            runtime = BehavioralRuntime(path)

            abnormal = {
                "authentication_failures": 200,
                "http_requests": 5000,
                "unique_source_ips": 500,
                "listening_ports": 50,
                "memory_usage_percent": 99,
                "disk_usage_percent": 99,
            }

            with patch(
                "serverroamer.behavioral_runtime.extract_features",
                return_value=abnormal,
            ):
                result = runtime.evaluate(
                    [],
                    [SimpleNamespace(kind="authentication_burst")],
                    collection_ok=True,
                    auth_complete=True,
                    http_complete=True,
                    sockets_complete=True,
                )

            self.assertEqual(result["status"], "analyzed")
            self.assertTrue(result["anomaly"])
            self.assertTrue(result["corroborated"])
            self.assertFalse(result["execution_authorized"])

    def test_disabled_integration(self):
        with patch.dict(os.environ, {}, clear=True):
            result = evaluate_behavior(
                None, [], [], source_errors=0
            )

        self.assertEqual(result["status"], "disabled")

    def test_integration_failure_is_contained(self):
        with patch.dict(os.environ, {
            "SERVERROAMER_ML_BASELINE": "/nonexistent/baseline"
        }):
            result = evaluate_behavior(
                None, [], [], source_errors=0
            )

        self.assertEqual(result["status"], "unavailable")
        self.assertFalse(result["execution_authorized"])


if __name__ == "__main__":
    unittest.main()
