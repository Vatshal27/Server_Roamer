from __future__ import annotations

import os
from datetime import datetime, timezone
from pathlib import Path

_runtime = None
_runtime_path = None


def evaluate_behavior(
    config,
    events,
    alerts,
    *,
    source_errors,
):
    global _runtime, _runtime_path

    path = os.environ.get("SERVERROAMER_ML_BASELINE")

    if not path:
        return {
            "status": "disabled",
            "execution_authorized": False,
        }

    try:
        from .behavioral_runtime import BehavioralRuntime

        if _runtime is None or _runtime_path != path:
            _runtime = BehavioralRuntime(path)
            _runtime_path = path

        auth_count = sum(
            event.kind == "authentication_failure"
            for event in events
        )

        http_count = sum(
            event.kind == "http_request"
            for event in events
        )

        # Existing collectors return bounded samples rather than
        # independently verified complete observation windows.
        # Require explicit experimental coverage acknowledgement.
        coverage_ack = (
            os.environ.get("SERVERROAMER_ML_EXPERIMENTAL")
            == "I_ACKNOWLEDGE_PARTIAL_TELEMETRY"
        )

        below_cap = (
            auth_count + http_count
            < config.max_events_per_cycle
        )

        profile = (
            "web" if any(
                source.enabled for source in config.access_logs
            ) else "general"
        )

        result = _runtime.evaluate(
            events,
            alerts,
            profile=profile,
            collection_ok=source_errors == 0,
            auth_complete=(
                coverage_ack
                and below_cap
                and (
                    config.auth_log_enabled
                    or config.journald_enabled
                )
            ),
            http_complete=(
                coverage_ack
                and below_cap
                and any(
                    source.enabled
                    for source in config.access_logs
                )
            ),
            sockets_complete=config.inventory_ports_enabled,
            disk_path=Path(config.state_path).parent,
            now=datetime.now(timezone.utc),
        )

        result["experimental"] = True
        result["coverage_verified"] = False

        return result

    except Exception as exc:
        return {
            "status": "unavailable",
            "reason": type(exc).__name__,
            "execution_authorized": False,
        }
