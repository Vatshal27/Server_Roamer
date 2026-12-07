import tempfile
import unittest

from pathlib import Path

from serverroamer.behavioral_detection import (
    BehavioralDetector,
    feature_vector,
)

from serverroamer.behavioral_runtime import (
    save_baseline,
    load_baseline,
)


def sample(index=0):
    return {
        "authentication_failures": index % 3,
        "unique_source_ips": index % 2,
        "listening_ports": 5,
        "memory_usage_percent": 30 + index % 10,
        "disk_usage_percent": 40,
    }


class BehavioralProfileTests(unittest.TestCase):

    def test_general_profile(self):
        self.assertEqual(
            len(feature_vector(sample(), "general")),
            5,
        )

    def test_web_profile(self):
        data = sample()
        data["http_requests"] = 10

        self.assertEqual(
            len(feature_vector(data, "web")),
            6,
        )

    def test_missing_http_rejected_for_web(self):
        with self.assertRaises(ValueError):
            feature_vector(sample(), "web")

    def test_general_model(self):
        detector = BehavioralDetector(profile="general")

        detector.fit([
            sample(i) for i in range(100)
        ])

        result = detector.analyze(sample())

        self.assertEqual(result["profile"], "general")
        self.assertFalse(result["execution_authorized"])

    def test_general_baseline_persistence(self):
        with tempfile.TemporaryDirectory() as directory:

            path = Path(directory) / "baseline.json"

            save_baseline(
                path,
                [sample(i) for i in range(100)],
                approved=True,
                profile="general",
            )

            detector = load_baseline(path)

            self.assertEqual(detector.profile, "general")
            self.assertTrue(detector.trained)


if __name__ == "__main__":
    unittest.main()
