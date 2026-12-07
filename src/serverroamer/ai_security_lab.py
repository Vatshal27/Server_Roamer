from datetime import datetime, timezone
from pathlib import Path
from tempfile import TemporaryDirectory

from .config import Config
from .models import SecurityEvent
from .collectors import collect_auth_failures
from .detection import (
    detect_auth_bursts,
    detect_http_request_bursts,
    detect_new_listeners,
    detect_resource_pressure,
    detect_storage_pressure,
    apply_alert_cooldown,
)

SCENARIOS = (
    "auth_boundary_validation",
    "duplicate_event_validation",
    "http_detection_validation",
    "listener_validation",
    "memory_pressure_validation",
    "storage_pressure_validation",
    "collector_failure_validation",
    "cooldown_validation",
)


def fixture(kind, attributes):
    return SecurityEvent.create(
        source="synthetic_lab",
        kind=kind,
        severity="info",
        message="Laboratory fixture",
        attributes=attributes,
    )


def run_scenario(scenario):
    config = Config()
    now = datetime.now(timezone.utc)

    if scenario == "auth_boundary_validation":
        events = [
            fixture("authentication_failure", {
                "peer_ip": "192.0.2.10",
                "fingerprint": f"{i:064x}",
            })
            for i in range(10)
        ]

        now = datetime.now(timezone.utc)

        below, _ = detect_auth_bursts(
            events[:9], config, now=now
        )
        at_threshold, _ = detect_auth_bursts(
            events, config, now=now
        )

        observed = {
            "below_threshold_alerts": len(below),
            "at_threshold_alerts": len(at_threshold),
        }
        passed = len(below) == 0 and len(at_threshold) == 1

    elif scenario == "duplicate_event_validation":
        event = fixture("authentication_failure", {
            "peer_ip": "192.0.2.10",
            "fingerprint": "a" * 64,
        })

        alerts, history = detect_auth_bursts(
            [event, event], config
        )

        observed = {
            "input_records": 2,
            "unique_records": len(history),
            "alerts": len(alerts),
        }
        passed = len(history) == 1 and not alerts

    elif scenario == "http_detection_validation":
        events = [
            fixture("http_request", {
                "peer_ip": "192.0.2.10",
                "fingerprint": f"{i:064x}",
            })
            for i in range(config.request_burst.count)
        ]

        alerts, _ = detect_http_request_bursts(
            events, config
        )

        observed = {
            "synthetic_requests": len(events),
            "alerts": len(alerts),
            "alert_kinds": [a.kind for a in alerts],
        }
        passed = (
            len(alerts) == 1
            and alerts[0].kind == "http_request_burst"
        )

    elif scenario == "listener_validation":
        event = fixture("listening_socket_observed", {
            "protocol": "tcp",
            "local_address": "127.0.0.1",
            "port": 8080,
            "state": "LISTEN",
        })

        new = detect_new_listeners([event], set())

        known = detect_new_listeners(
            [event], {("tcp", "127.0.0.1", 8080)}
        )

        observed = {
            "new_listener_alerts": len(new),
            "known_listener_alerts": len(known),
        }
        passed = len(new) == 1 and not known

    elif scenario == "memory_pressure_validation":
        low = fixture("host_memory_observed", {
            "memory_total_kib": 10000,
            "memory_available_kib": 400,
        })

        normal = fixture("host_memory_observed", {
            "memory_total_kib": 10000,
            "memory_available_kib": 5000,
        })

        low_alerts = detect_resource_pressure([low])
        normal_alerts = detect_resource_pressure([normal])

        observed = {
            "low_memory_alerts": len(low_alerts),
            "normal_memory_alerts": len(normal_alerts),
        }
        passed = len(low_alerts) == 1 and not normal_alerts

    elif scenario == "storage_pressure_validation":
        alerts = detect_storage_pressure(
            audit_bytes=950,
            audit_limit_bytes=1000,
            disk_free_bytes=50,
            disk_total_bytes=1000,
        )

        observed = {
            "alerts": len(alerts),
            "alert_kinds": [a.kind for a in alerts],
            "severities": [a.severity for a in alerts],
        }
        passed = (
            {a.kind for a in alerts} == {
                "audit_capacity_warning",
                "disk_space_warning",
            }
            and all(a.severity == "high" for a in alerts)
        )

    elif scenario == "collector_failure_validation":
        with TemporaryDirectory() as directory:
            local_config = Config(
                auth_log_path=Path(directory) / "missing.log",
                auth_log_enabled=True,
            )

            events = collect_auth_failures(local_config)

        observed = {
            "events": len(events),
            "event_kinds": [e.kind for e in events],
        }
        passed = (
            len(events) == 1
            and events[0].kind == "collector_unavailable"
        )

    elif scenario == "cooldown_validation":
        event = fixture("authentication_burst", {
            "peer_ip": "192.0.2.10",
        })

        first, history = apply_alert_cooldown(
            [event], {}, 300, now=now
        )

        repeated, _ = apply_alert_cooldown(
            [event], history, 300, now=now
        )

        observed = {
            "initial_alerts": len(first),
            "repeated_alerts": len(repeated),
        }
        passed = len(first) == 1 and not repeated

    else:
        raise ValueError("Unsupported laboratory scenario")

    return {
        "scenario": scenario,
        "execution_type": "synthetic_dry_run",
        "status": "pass" if passed else "fail",
        "actual_observations": observed,
    }
