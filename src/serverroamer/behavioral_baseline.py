from __future__ import annotations

from collections import deque

from .behavioral_detection import (
    BehavioralDetector,
    feature_vector,
)


class BehavioralBaseline:

    def __init__(self, minimum_samples=100, maximum_samples=1000):
        if not 100 <= minimum_samples <= maximum_samples <= 10000:
            raise ValueError("Invalid baseline limits")

        self.minimum_samples = minimum_samples
        self.samples = deque(maxlen=maximum_samples)
        self.detector = BehavioralDetector()

    @property
    def ready(self):
        return self.detector.trained

    def add_sample(
        self,
        sample,
        *,
        trusted=False,
        collection_ok=False,
        active_alerts=False,
    ):
        if self.ready:
            return False

        if not trusted or not collection_ok or active_alerts:
            return False

        feature_vector(sample)
        self.samples.append(dict(sample))
        return True

    def train(self):
        if self.ready:
            raise RuntimeError("Baseline already trained")

        if len(self.samples) < self.minimum_samples:
            raise RuntimeError("Insufficient trusted samples")

        self.detector.fit(list(self.samples))

    def analyze(self, sample):
        if not self.ready:
            return {
                "status": "baseline_not_ready",
                "samples": len(self.samples),
                "required_samples": self.minimum_samples,
                "execution_authorized": False,
            }

        return {
            "status": "analyzed",
            **self.detector.analyze(sample),
        }
