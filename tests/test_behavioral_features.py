import unittest
from datetime import datetime, timedelta, timezone

from serverroamer.models import SecurityEvent
from serverroamer.behavioral_features import extract_features
from serverroamer.behavioral_baseline import BehavioralBaseline


class BehavioralFeatureTests(unittest.TestCase):

    def setUp(self):
        self.now = datetime.now(timezone.utc)

        self.memory = self.event(
            "host_memory_observed",
            {
                "memory_total_kib": 10000,
                "memory_available_kib": 6000,
            },
        )

        self.coverage = {
            "auth_complete": True,
            "http_complete": True,
            "sockets_complete": True,
            "now": self.now,
        }

    def event(self, kind, attributes, age=0):
        return SecurityEvent(
            timestamp=(
                self.now - timedelta(seconds=age)
            ).isoformat(),
            source="test",
            kind=kind,
            severity="info",
            message="Test event",
            attributes=attributes,
        )

    def test_duplicate_auth_events(self):
        event = self.event(
            "authentication_failure",
            {"peer_ip": "192.0.2.10", "fingerprint": "abc"},
        )

        sample = extract_features(
            [self.memory, event, event],
            **self.coverage,
        )

        self.assertEqual(sample["authentication_failures"], 1)
        self.assertEqual(sample["unique_source_ips"], 1)
        self.assertEqual(sample["memory_usage_percent"], 40)

    def test_expired_events(self):
        event = self.event(
            "http_request",
            {"peer_ip": "192.0.2.10", "fingerprint": "old"},
            age=120,
        )

        sample = extract_features(
            [self.memory, event],
            **self.coverage,
        )

        self.assertEqual(sample["http_requests"], 0)

    def test_missing_memory(self):
        with self.assertRaises(ValueError):
            extract_features([], **self.coverage)

    def test_collector_failure(self):
        event = self.event("collector_unavailable", {})

        with self.assertRaises(ValueError):
            extract_features(
                [self.memory, event],
                **self.coverage,
            )

    def test_incomplete_coverage(self):
        self.coverage["http_complete"] = False

        with self.assertRaises(ValueError):
            extract_features([self.memory], **self.coverage)

    def test_baseline_rejects_untrusted_sample(self):
        sample = extract_features(
            [self.memory],
            **self.coverage,
        )

        baseline = BehavioralBaseline()

        self.assertFalse(baseline.add_sample(sample))
        self.assertEqual(len(baseline.samples), 0)

    def test_baseline_rejects_active_alerts(self):
        sample = extract_features(
            [self.memory],
            **self.coverage,
        )

        baseline = BehavioralBaseline()

        self.assertFalse(baseline.add_sample(
            sample,
            trusted=True,
            collection_ok=True,
            active_alerts=True,
        ))

    def test_baseline_not_ready(self):
        baseline = BehavioralBaseline()

        self.assertFalse(baseline.ready)
        self.assertEqual(
            baseline.analyze({})["status"],
            "baseline_not_ready",
        )

        with self.assertRaises(RuntimeError):
            baseline.train()

    def test_baseline_training(self):
        sample = extract_features(
            [self.memory],
            **self.coverage,
        )

        baseline = BehavioralBaseline()

        for index in range(100):
            row = dict(sample)
            row["http_requests"] = index % 20

            self.assertTrue(baseline.add_sample(
                row,
                trusted=True,
                collection_ok=True,
            ))

        baseline.train()

        self.assertTrue(baseline.ready)
        self.assertFalse(baseline.add_sample(
            sample,
            trusted=True,
            collection_ok=True,
        ))

        self.assertEqual(
            baseline.analyze(sample)["status"],
            "analyzed",
        )


if __name__ == "__main__":
    unittest.main()
