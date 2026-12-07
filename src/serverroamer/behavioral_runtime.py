from __future__ import annotations

import json
import os
import stat
import tempfile
from pathlib import Path

from .behavioral_detection import BehavioralDetector, feature_vector
from .behavioral_features import extract_features

MAX_BASELINE_BYTES = 2_000_000

CORRELATION_KINDS = frozenset({
    "authentication_burst",
    "http_request_burst",
    "new_listening_port",
    "low_memory_pressure",
    "disk_space_warning",
})


def save_baseline(path, samples, *, approved=False, profile="web"):
    if approved is not True:
        raise PermissionError("Explicit baseline approval required")

    if not 100 <= len(samples) <= 10000:
        raise ValueError("Invalid baseline size")

    for sample in samples:
        feature_vector(sample, profile)

    path = Path(path)
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)

    info = path.parent.stat()

    if info.st_uid != os.getuid() or info.st_mode & 0o077:
        raise PermissionError("Baseline directory must be private")

    payload = json.dumps({
        "schema_version": 2,
        "profile": profile,
        "window_seconds": 60,
        "samples": samples,
    }, allow_nan=False).encode()

    if len(payload) > MAX_BASELINE_BYTES:
        raise ValueError("Baseline exceeds storage limit")

    fd, temporary = tempfile.mkstemp(dir=path.parent)

    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(payload)
            handle.flush()
            os.fsync(handle.fileno())

        os.replace(temporary, path)

        directory = os.open(path.parent, os.O_DIRECTORY)
        try:
            os.fsync(directory)
        finally:
            os.close(directory)
    finally:
        if os.path.exists(temporary):
            os.unlink(temporary)


def load_baseline(path):
    fd = os.open(
        path,
        os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK,
    )

    with os.fdopen(fd, "rb") as handle:
        info = os.fstat(handle.fileno())

        if (
            not stat.S_ISREG(info.st_mode)
            or info.st_uid != os.getuid()
            or info.st_mode & 0o077
            or info.st_nlink != 1
        ):
            raise PermissionError("Unsafe baseline file")

        raw = handle.read(MAX_BASELINE_BYTES + 1)

    if len(raw) > MAX_BASELINE_BYTES:
        raise ValueError("Baseline exceeds storage limit")

    data = json.loads(raw)

    if not isinstance(data, dict):
        raise ValueError("Invalid baseline")

    required = {
        "schema_version",
        "window_seconds",
        "samples",
    }

    if data.get("schema_version") == 2:
        required.add("profile")

    if set(data) != required:
        raise ValueError("Invalid baseline fields")

    if type(data["schema_version"]) is not int:
        raise ValueError("Invalid schema")

    if data["schema_version"] not in (1, 2) or data["window_seconds"] != 60:
        raise ValueError("Unsupported baseline")

    samples = data["samples"]

    if not isinstance(samples, list):
        raise ValueError("Invalid baseline samples")

    profile = data.get("profile", "web")
    detector = BehavioralDetector(profile=profile)
    detector.fit(samples)

    return detector


def correlate(result, alerts):
    matched = sorted({
        event.kind
        for event in alerts
        if event.kind in CORRELATION_KINDS
    })

    anomaly = result["anomaly"]

    return {
        **result,
        "correlated_alerts": matched if anomaly else [],
        "corroborated": anomaly and bool(matched),
        "severity": (
            "high" if anomaly and matched
            else "medium" if anomaly
            else "info"
        ),
        "recommended_action": (
            "investigate" if anomaly else "observe"
        ),
        "execution_authorized": False,
    }


class BehavioralRuntime:

    def __init__(self, baseline_path):
        self.baseline_path = Path(baseline_path)
        self.detector = None
        self.identity = None

    def evaluate(
        self,
        events,
        alerts,
        *,
        collection_ok,
        auth_complete,
        http_complete,
        sockets_complete,
        disk_path="/",
        now=None,
        profile="web",
    ):
        if not collection_ok:
            return self.unavailable("collection_degraded")

        if not all((
            auth_complete,
            http_complete or profile == "general",
            sockets_complete,
        )):
            return self.unavailable("incomplete_telemetry")

        try:
            info = self.baseline_path.lstat()

            identity = (
                info.st_dev,
                info.st_ino,
                info.st_size,
                info.st_mtime_ns,
                info.st_ctime_ns,
            )

            if self.detector is None or identity != self.identity:
                self.detector = load_baseline(self.baseline_path)
                self.identity = identity

            if self.detector.profile != profile:
                return self.unavailable("baseline_profile_mismatch")

            sample = extract_features(
                events,
                auth_complete=auth_complete,
                http_complete=http_complete,
                sockets_complete=sockets_complete,
                disk_path=disk_path,
                now=now,
                profile=profile,
            )

            return {
                "status": "analyzed",
                **correlate(
                    self.detector.analyze(sample),
                    alerts,
                ),
            }

        except FileNotFoundError:
            return self.unavailable("baseline_or_telemetry_missing")

        except Exception as exc:
            self.detector = None
            self.identity = None

            return self.unavailable(
                f"behavioral_error:{type(exc).__name__}"
            )

    @staticmethod
    def unavailable(reason):
        return {
            "status": "unavailable",
            "reason": reason,
            "execution_authorized": False,
        }
