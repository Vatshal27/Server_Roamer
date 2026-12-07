import random
import unittest

from serverroamer.behavioral_detection import (
    BehavioralDetector,
    feature_vector,
)


class BehavioralDetectionTests(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        rng = random.Random(42)

        cls.baseline = [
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

        cls.normal = {
            "authentication_failures": 1,
            "http_requests": 45,
            "unique_source_ips": 5,
            "listening_ports": 4,
            "memory_usage_percent": 40,
            "disk_usage_percent": 45,
        }

        cls.detector = BehavioralDetector()
        cls.detector.fit(cls.baseline)

    def test_normal_behavior(self):
        result = self.detector.analyze(self.normal)
        self.assertFalse(result["anomaly"])

    def test_abnormal_behavior(self):
        sample = {
            "authentication_failures": 200,
            "http_requests": 5000,
            "unique_source_ips": 500,
            "listening_ports": 50,
            "memory_usage_percent": 99,
            "disk_usage_percent": 99,
        }
        result = self.detector.analyze(sample)
        self.assertTrue(result["anomaly"])
        self.assertFalse(result["execution_authorized"])

    def test_untrained_model(self):
        with self.assertRaises(RuntimeError):
            BehavioralDetector().analyze(self.normal)

    def test_insufficient_baseline(self):
        with self.assertRaises(ValueError):
            BehavioralDetector().fit(self.baseline[:10])

    def test_missing_feature(self):
        sample = dict(self.normal)
        del sample["http_requests"]
        with self.assertRaises(ValueError):
            feature_vector(sample)

    def test_invalid_percentage(self):
        sample = dict(self.normal)
        sample["memory_usage_percent"] = 101
        with self.assertRaises(ValueError):
            feature_vector(sample)

    def test_nonfinite_value(self):
        sample = dict(self.normal)
        sample["http_requests"] = float("nan")
        with self.assertRaises(ValueError):
            feature_vector(sample)

    def test_boolean_value(self):
        sample = dict(self.normal)
        sample["authentication_failures"] = True
        with self.assertRaises(ValueError):
            feature_vector(sample)


if __name__ == "__main__":
    unittest.main()
