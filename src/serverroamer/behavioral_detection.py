from __future__ import annotations

import math
from collections.abc import Mapping

from sklearn.ensemble import IsolationForest

FEATURES = (
    "authentication_failures",
    "http_requests",
    "unique_source_ips",
    "listening_ports",
    "memory_usage_percent",
    "disk_usage_percent",
)


GENERAL_FEATURES = tuple(
    name for name in FEATURES if name != "http_requests"
)

PROFILES = {
    "general": GENERAL_FEATURES,
    "web": FEATURES,
}


def feature_vector(sample, profile="web"):
    if profile not in PROFILES:
        raise ValueError("Unsupported behavioral profile")

    fields = PROFILES[profile]
    if not isinstance(sample, Mapping):
        raise ValueError("Invalid sample")

    if set(sample) != set(fields):
        raise ValueError("Invalid feature fields")

    vector = []

    for name in fields:
        value = sample[name]

        if type(value) not in (int, float):
            raise ValueError(f"Invalid feature: {name}")

        if not math.isfinite(value) or value < 0:
            raise ValueError(f"Invalid feature: {name}")

        if name.endswith("_percent") and value > 100:
            raise ValueError(f"Invalid percentage: {name}")

        vector.append(float(value))

    return vector


class BehavioralDetector:

    def __init__(self, profile="web"):
        if profile not in PROFILES:
            raise ValueError("Unsupported behavioral profile")

        self.profile = profile
        self.model = IsolationForest(
            n_estimators=100,
            contamination=0.02,
            random_state=42,
            n_jobs=1,
        )
        self.trained = False

    def fit(self, samples):
        if not 100 <= len(samples) <= 10000:
            raise ValueError("Baseline requires 100-10000 samples")

        vectors = [feature_vector(sample, self.profile) for sample in samples]

        self.trained = False
        self.model.fit(vectors)
        self.trained = True

    def analyze(self, sample):
        if not self.trained:
            raise RuntimeError("Baseline not trained")

        vector = feature_vector(sample, self.profile)

        prediction = int(self.model.predict([vector])[0])
        score = float(self.model.decision_function([vector])[0])

        return {
            "detector": "isolation_forest",
            "anomaly": prediction == -1,
            "anomaly_score": -score,
            "features": dict(zip(PROFILES[self.profile], vector)),
            "profile": self.profile,
            "execution_authorized": False,
        }
