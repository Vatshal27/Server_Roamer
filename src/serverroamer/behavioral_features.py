from __future__ import annotations

import ipaddress
import shutil
from datetime import datetime, timedelta, timezone

from .behavioral_detection import feature_vector


def extract_features(
    events,
    *,
    auth_complete,
    http_complete,
    sockets_complete,
    disk_path="/",
    now=None,
    profile="web",
):
    if profile not in ("general", "web"):
        raise ValueError("Unsupported behavioral profile")

    if not (
        auth_complete
        and sockets_complete
        and (profile == "general" or http_complete)
    ):
        raise ValueError("Incomplete telemetry coverage")

    if any(event.kind == "collector_unavailable" for event in events):
        raise ValueError("Collector unavailable")

    now = now or datetime.now(timezone.utc)
    cutoff = now - timedelta(seconds=60)

    auth = set()
    requests = set()
    peers = set()
    listeners = set()
    memory = None

    for event in events:
        if profile == "general" and event.kind == "http_request":
            continue

        attrs = event.attributes

        if event.kind in ("authentication_failure", "http_request"):
            stamp = datetime.fromisoformat(
                event.timestamp.replace("Z", "+00:00")
            )

            if stamp.tzinfo is None:
                raise ValueError("Missing timestamp timezone")

            if not cutoff <= stamp <= now:
                continue

            fingerprint = attrs.get("fingerprint")

            if not isinstance(fingerprint, str) or not fingerprint:
                raise ValueError("Missing event fingerprint")

            peer = str(ipaddress.ip_address(attrs["peer_ip"]))
            peers.add(peer)

            if event.kind == "authentication_failure":
                auth.add(fingerprint)
            else:
                requests.add(fingerprint)

        elif event.kind == "listening_socket_observed":
            listeners.add((
                attrs["protocol"],
                attrs["local_address"],
                attrs["port"],
            ))

        elif event.kind == "host_memory_observed":
            total = attrs["memory_total_kib"]
            available = attrs["memory_available_kib"]

            if not total > 0 or not 0 <= available <= total:
                raise ValueError("Invalid memory telemetry")

            memory = 100 * (total - available) / total

    if memory is None:
        raise ValueError("Memory telemetry unavailable")

    disk = shutil.disk_usage(disk_path)

    if disk.total <= 0:
        raise ValueError("Invalid disk telemetry")

    sample = {
        "authentication_failures": len(auth),
        "http_requests": len(requests),
        "unique_source_ips": len(peers),
        "listening_ports": len(listeners),
        "memory_usage_percent": memory,
        "disk_usage_percent": 100 * disk.used / disk.total,
    }

    if profile == "general":
        sample.pop("http_requests")

    feature_vector(sample, profile)
    return sample
