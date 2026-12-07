from __future__ import annotations

import hashlib
import ipaddress
import json
import os
import pwd
import re
import signal
import socket
import socket as socket_module
import struct
import sys
import tempfile
from pathlib import Path
from typing import Any

from .config import load_config
from .models import SecurityEvent
from .response import NftablesEnforcer, NftablesResponsePolicy, build_temporary_block_plan
from .store import Store

SOCKET_PATH = Path("/run/serverroamer/response.sock")
MAX_REQUEST_BYTES = 128_000
MAX_EVENTS = 1000
MAX_EVENT_BYTES = 16_000



def _write_result(path: Path, result: dict[str, object]) -> None:
    import tempfile

    parent = path.parent
    parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    temporary_path: Path | None = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="w", encoding="utf-8", dir=parent, prefix=f".{path.name}.",
            suffix=".tmp", delete=False,
        ) as handle:
            temporary_path = Path(handle.name)
            os.fchmod(handle.fileno(), 0o600)
            json.dump(result, handle, indent=2, sort_keys=True, allow_nan=False)
            handle.write("\n")
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temporary_path, path)
    finally:
        if temporary_path is not None:
            temporary_path.unlink(missing_ok=True)


def _load_decision(path: Path) -> dict[str, object]:
    with path.open("rb") as handle:
        raw = handle.read(16_385)
    if len(raw) > 16_384:
        raise ValueError("decision file exceeds the 16 KiB limit")
    decision = json.loads(
        raw,
        object_pairs_hook=_reject_duplicate_keys,
        parse_constant=_reject_json_constant,
    )
    if not isinstance(decision, dict) or set(decision) != {"schema_version", "scenario"}:
        raise ValueError("decision JSON must contain only schema_version and scenario")
    if type(decision["schema_version"]) is not int or decision["schema_version"] != 1:
        raise ValueError("decision schema_version must be integer 1")
    if not isinstance(decision["scenario"], str):
        raise ValueError("scenario must be a string")
    return decision


def _result_record(
    scenario: str, execution_type: str, expected: object,
    observations: object, passed: bool, started: float,
    error: str | None = None,
) -> dict[str, object]:
    import time
    from datetime import UTC, datetime

    result: dict[str, object] = {
        "schema_version": 1,
        "scenario": scenario,
        "execution_type": execution_type,
        "expected_results": expected,
        "actual_observations": observations,
        "status": "pass" if passed else "fail",
        "duration_seconds": round(time.monotonic() - started, 3),
        "timestamp": datetime.now(UTC).isoformat(),
    }
    if error is not None:
        result["errors"] = error[:1000]
    return result


from .ai_security_lab import SCENARIOS as EXPANDED_SCENARIOS

APPROVED_SCENARIOS = frozenset({
    "detection_threshold", "allowlist_validation", "block_expiration",
    "false_positive_check", "audit_integrity",
}) | frozenset(EXPANDED_SCENARIOS)


def _run_lab_scenario_bounded(
    scenario: str, timeout_seconds: int,
) -> tuple[str, object, object, bool]:
    """Dispatch a fixed local scenario; blocking path has its own subprocess timeout."""
    if scenario not in APPROVED_SCENARIOS:
        raise ValueError("unsupported scenario registry entry")
    if scenario == "block_expiration":
        return _execute_lab_scenario(scenario, timeout_seconds)

    import threading

    if threading.current_thread() is not threading.main_thread():
        raise RuntimeError("Synthetic scenarios require the main thread")

    if signal.getitimer(signal.ITIMER_REAL) != (0.0, 0.0):
        raise RuntimeError("An existing execution timer is active")

    def deadline(signum, frame):
        raise TimeoutError("Scenario execution deadline exceeded")

    previous = signal.signal(signal.SIGALRM, deadline)

    try:
        signal.setitimer(signal.ITIMER_REAL, timeout_seconds)
        return _execute_lab_scenario(scenario, timeout_seconds)
    finally:
        signal.setitimer(signal.ITIMER_REAL, 0)
        signal.signal(signal.SIGALRM, previous)


def _execute_lab_scenario(scenario: str, timeout_seconds: int) -> tuple[str, object, object, bool]:
    from .blocking_docker_lab import build_synthetic_auth_attack_plan as build_plan

    if scenario == "detection_threshold":
        with tempfile.TemporaryDirectory(prefix="serverroamer-ai-detection-") as directory:
            evidence, alerts, plan = build_plan(
                Path(directory) / "synthetic-auth.log", attempts=10,
            )
            no_evidence, no_alerts, no_plan = build_plan(
                Path(directory) / "below-threshold.log", attempts=9,
            )
        observed = {
            "qualifying_failures": len(evidence), "qualifying_alerts": len(alerts),
            "qualifying_candidates": len(plan), "candidate_ip": plan[0].address if plan else None,
            "below_threshold_failures": len(no_evidence), "below_threshold_alerts": len(no_alerts),
            "below_threshold_candidates": len(no_plan),
        }
        passed = (
            len(evidence), len(alerts), len(plan), len(no_evidence), len(no_alerts), len(no_plan)
        ) == (10, 1, 1, 9, 0, 0)
        return "synthetic_dry_run", {"description": "10 failures create one candidate; 9 failures create none"}, observed, passed
    if scenario == "allowlist_validation":
        with tempfile.TemporaryDirectory(prefix="serverroamer-ai-allowlist-") as directory:
            _, _, candidates = build_plan(
                Path(directory) / "serverroamer-ai-allowlist.log", attempts=10,
            )
            policy = NftablesResponsePolicy(
                enabled=True, dry_run=True, minimum_auth_failures=10,
                management_allowlist=("8.8.8.8/32",), recovery_confirmed=True,
            )
            evidence, alerts, _ = build_plan(
                Path(directory) / "serverroamer-ai-allowlist-check.log", attempts=10,
            )
            protected = build_temporary_block_plan([*evidence, *alerts], policy)
            observed = {
                "unprotected_candidates": len(candidates),
                "protected_candidates": len(protected),
                "protected_ip_absent": all(item.address != "8.8.8.8" for item in protected),
            }
            return "synthetic_dry_run", {"description": "management allowlist source is never a candidate"}, observed, len(candidates) == 1 and len(protected) == 0
    if scenario == "block_expiration":
        from .blocking_lab import run_namespace_blocking_smoke

        output = run_namespace_blocking_smoke(timeout_seconds=min(timeout_seconds, 30))
        passed = output.startswith("PASS:") and "after the TTL expired" in output
        return (
            "isolated_network_namespace_firewall",
            {"description": "source drops temporarily then traffic recovers after TTL"},
            {"lab_output": output}, passed,
        )
    if scenario == "false_positive_check":
        with tempfile.TemporaryDirectory(prefix="serverroamer-ai-fp-") as directory:
            evidence, alerts, candidates = build_plan(
                Path(directory) / "benign-below-threshold.log", attempts=2,
            )
        observed = {
            "benign_low_volume_failures": len(evidence),
            "alerts": len(alerts), "block_candidates": len(candidates),
        }
        passed = len(evidence) == 2 and len(alerts) == 0 and len(candidates) == 0
        return "synthetic_dry_run", {"description": "two failures produce no alert/candidate"}, observed, passed
    if scenario == "audit_integrity":
        from .models import SecurityEvent
        from .store import Store

        with tempfile.TemporaryDirectory(prefix="serverroamer-ai-audit-") as directory:
            root = Path(directory)
            store = Store(root / "state.json", root / "audit.jsonl")
            store.append_audit([SecurityEvent.create(
                source="ai-lab", kind="scenario_validation", severity="info",
                message="synthetic audit integrity fixture",
            )])
            valid = store.verify_audit()
            with (root / "audit.jsonl").open("a", encoding="utf-8") as handle:
                handle.write("{}\n")
            tampered = store.verify_audit()
        audit_observed: dict[str, object] = {"valid_fixture_report": valid, "tampered_fixture_report": tampered}
        passed = bool(valid.get("valid")) and not bool(tampered.get("valid"))
        return (
            "synthetic_dry_run",
            {"description": "valid fixture verifies and appended tampering is rejected"},
            audit_observed, passed,
        )
    if scenario in EXPANDED_SCENARIOS:
        from .ai_security_lab import run_scenario

        result = run_scenario(scenario)

        return (
            "synthetic_dry_run",
            {"description": f"Validate {scenario}"},
            result["actual_observations"],
            result["status"] == "pass",
        )

    raise ValueError("unsupported scenario")


def run_security_test_interface(
    decision_path: Path, result_path: Path, *, timeout_seconds: int = 60,
) -> dict[str, object]:
    """Validate a local decision and execute one fixed lab scenario."""
    import time
    allowed = APPROVED_SCENARIOS
    scenario: str | None = None
    started = time.monotonic()
    try:
        if isinstance(timeout_seconds, bool) or not isinstance(timeout_seconds, int) or not 1 <= timeout_seconds <= 60:
            raise ValueError("timeout must be from 1 through 60 seconds")
        decision = _load_decision(decision_path)
        scenario = str(decision["scenario"])
        if scenario not in allowed:
            raise ValueError("scenario is not in the approved fixed registry")
        if scenario == "block_expiration" and timeout_seconds < 10:
            raise ValueError("block_expiration requires timeout of at least 10 seconds")
        execution, expected, actual, passed = _run_lab_scenario_bounded(scenario, timeout_seconds)
        result = _result_record(scenario, execution, expected, actual, passed, started)
    except (OSError, ValueError, RuntimeError, json.JSONDecodeError, RecursionError) as exc:
        result = _result_record(
            scenario or "invalid_decision", "not_executed", None, None,
            False, started, f"{type(exc).__name__}: {str(exc)}",
        )
    _write_result(result_path, result)
    return result


def ai_test_main() -> int:
    import argparse

    parser = argparse.ArgumentParser(
        prog="serverroamer-ai-test",
        description="Run one approved local ServerRoamer lab scenario",
    )
    parser.add_argument("--decision", type=Path, required=True)
    parser.add_argument("--results", type=Path, default=Path("test_results.json"))
    parser.add_argument("--timeout", type=int, default=60)
    args = parser.parse_args()
    result = run_security_test_interface(args.decision, args.results, timeout_seconds=args.timeout)
    print(json.dumps(result, indent=2))
    return 0 if result["status"] == "pass" else 2


def _event_from_wire(raw: object) -> SecurityEvent:
    if not isinstance(raw, dict) or set(raw) != {"timestamp", "source", "kind", "severity", "message", "attributes"}:
        raise ValueError("event schema is invalid")
    for field in ("timestamp", "source", "kind", "severity", "message"):
        value = raw[field]
        if not isinstance(value, str) or len(value) > 1024:
            raise ValueError("event text field is invalid or oversized")
    attributes = raw["attributes"]
    try:
        encoded_attributes = json.dumps(attributes, separators=(",", ":"), allow_nan=False)
    except (TypeError, ValueError, RecursionError) as exc:
        raise ValueError("event attributes are invalid") from exc
    if not isinstance(attributes, dict) or len(encoded_attributes) > MAX_EVENT_BYTES:
        raise ValueError("event attributes are invalid or oversized")
    return SecurityEvent(
        timestamp=raw["timestamp"], source=raw["source"], kind=raw["kind"],
        severity=raw["severity"], message=raw["message"], attributes=attributes,
    )


def _policy(config_path: Path) -> tuple[Any, NftablesResponsePolicy]:
    config = load_config(config_path)
    if (
        not config.response.enabled
        or not config.response.enforcement_enabled
        or not config.response.enforcement_approved
    ):
        raise PermissionError("automatic response is not explicitly enabled and approved")
    if not config.response.recovery_confirmed or not config.response.management_allowlist:
        raise PermissionError("automatic response requires a management allowlist and confirmed recovery")
    policy = NftablesResponsePolicy(
        enabled=True, dry_run=True, ttl_seconds=config.response.ttl_seconds,
        allowlisted_ips=config.allowlisted_ips,
        minimum_auth_failures=config.response.minimum_auth_failures,
        minimum_http_requests=config.response.minimum_http_requests,
        management_allowlist=config.response.management_allowlist,
        recovery_confirmed=config.response.recovery_confirmed,
    )
    return config, policy


def _config_digest(config_path: Path) -> str:
    import hashlib

    return hashlib.sha256(config_path.read_bytes()).hexdigest()


def _append_applied_audit(config_path: Path, plan: list[dict[str, object]], expected_hash: str) -> None:
    import fcntl

    if _config_digest(config_path) != expected_hash:
        raise RuntimeError("response policy changed during broker action; audit refused")
    config = load_config(config_path)
    lock_path = config.state_path.parent / "response-audit.lock"
    lock_path.parent.mkdir(parents=True, exist_ok=True)
    with lock_path.open("a", encoding="utf-8") as lock_file:
        fcntl.flock(lock_file.fileno(), fcntl.LOCK_EX)
        if _config_digest(config_path) != expected_hash:
            raise RuntimeError("response policy changed during broker action; audit refused")
        audit_block_decision(config_path, plan=plan, expected_config_hash=expected_hash)


def _wait_for_rollback_guard(timeout_seconds: float = 10.0) -> None:
    import time

    deadline = time.monotonic() + timeout_seconds
    while time.monotonic() < deadline:
        if not Path("/etc/serverroamer/.firewall-rollback-armed").exists():
            return
        time.sleep(0.1)
    raise RuntimeError("response broker waited for monitor exit but rollback marker is still armed")


def audit_block_decision(
    config_path: Path, *, plan: list[dict[str, object]],
    expected_config_hash: str | None = None,
) -> None:
    """Persist a minimal applied-action record after broker reports success."""
    if not plan:
        return
    config = load_config(config_path)
    if expected_config_hash is not None and _config_digest(config_path) != expected_config_hash:
        raise RuntimeError("response policy changed during broker action; audit refused")
    events = []
    for item in plan:
        address = item.get("address")
        ttl = item.get("timeout_seconds")
        family = item.get("family")
        count = item.get("evidence_count")
        reason = item.get("reason")
        if (
            not isinstance(address, str)
            or isinstance(ttl, bool) or not isinstance(ttl, int)
            or isinstance(family, bool) or not isinstance(family, int)
            or isinstance(count, bool) or not isinstance(count, int)
            or reason != "authentication_burst"
        ):
            raise ValueError("broker action result is malformed")
        events.append(SecurityEvent.create(
            source="response.nftables",
            kind="temporary_source_block_applied",
            severity="warning",
            message="A qualified authentication-burst source was temporarily blocked.",
            attributes={
                "peer_ip": address, "family": family, "ttl_seconds": ttl,
                "reason": reason, "evidence_count": count,
            },
        ))

    Store(
        config.state_path,
        config.audit_path,
        max_audit_bytes=config.max_audit_bytes,
        audit_retention_policy=config.audit_retention_policy,
        acknowledge_audit_data_loss=config.audit_retention_acknowledge_data_loss,
    ).append_audit(events)


def _request_payload(events: list[SecurityEvent], *, collection_status: str) -> dict[str, object]:
    if len(events) > MAX_EVENTS:
        raise ValueError("automatic-response evidence exceeds event limit")
    encoded_events = [event.to_dict() for event in events]
    auth_evidence = [event for event in encoded_events if event["kind"] == "authentication_failure"]
    alerts = [event for event in encoded_events if event["kind"] == "authentication_burst"]
    canonical = json.dumps(
        {"auth_evidence": auth_evidence, "alerts": alerts},
        sort_keys=True, separators=(",", ":"),
    )
    request_id = hashlib.sha256(canonical.encode()).hexdigest()
    return {
        "schema": 1,
        "request_id": request_id,
        "collection_status": collection_status,
        "auth_evidence": auth_evidence,
        "alerts": alerts,
    }


def apply_automatic_response(
    config_path: Path,
    *,
    events: list[SecurityEvent],
    collection_status: str,
) -> dict[str, object]:
    """Submit a qualifying monitor-cycle request to the isolated privileged broker."""
    _, policy = _policy(config_path)
    if collection_status != "ok":
        raise RuntimeError("automatic response refused because monitor collection is degraded")
    payload = _request_payload(events, collection_status=collection_status)
    evidence = [event for event in events if event.kind == "authentication_failure"]
    alerts = [event for event in events if event.kind == "authentication_burst"]
    plan = build_temporary_block_plan(alerts + evidence, policy)
    if os.environ.get("SERVERROAMER_ENABLE_NFTABLES_BLOCKING") != "I_ACKNOWLEDGE_TEMPORARY_SOURCE_BLOCKING":
        raise PermissionError("automatic response lacks the required operator gate")
    if not plan:
        return {"applied": 0, "plan": []}
    result = request_privileged_apply(payload)
    return result


def request_privileged_apply(
    payload: dict[str, object],
    *,
    socket_path: Path = SOCKET_PATH,
    timeout: float = 45.0,
) -> dict[str, object]:
    encoded = json.dumps(payload, separators=(",", ":")).encode("utf-8") + b"\n"
    if len(encoded) > MAX_REQUEST_BYTES:
        raise ValueError("automatic-response request exceeds byte limit")
    with socket_module.socket(socket_module.AF_UNIX, socket_module.SOCK_STREAM) as channel:
        channel.settimeout(timeout)
        channel.connect(str(socket_path))
        channel.sendall(encoded)
        response = bytearray()
        while len(response) <= MAX_REQUEST_BYTES:
            chunk = channel.recv(min(4096, MAX_REQUEST_BYTES + 1 - len(response)))
            if not chunk:
                break
            response.extend(chunk)
            if b"\n" in response:
                break
    if len(response) > MAX_REQUEST_BYTES or b"\n" not in response or response.count(b"\n") != 1:
        raise RuntimeError("response broker returned an incomplete or oversized response")
    response_line = bytes(response)[:-1]
    try:
        result = json.loads(
            response_line,
            object_pairs_hook=_reject_duplicate_keys,
            parse_constant=_reject_json_constant,
        )
    except (json.JSONDecodeError, RecursionError, ValueError) as exc:
        raise RuntimeError("response broker returned invalid JSON") from exc
    if not isinstance(result, dict) or result.get("ok") is not True:
        raise RuntimeError("privileged response broker refused or failed the request")
    applied, plan = result.get("applied"), result.get("plan")
    if isinstance(applied, bool) or not isinstance(applied, int) or not isinstance(plan, list):
        raise RuntimeError("privileged response broker returned an invalid result")
    if not all(isinstance(item, dict) for item in plan):
        raise RuntimeError("privileged response broker returned an invalid plan")
    return {"applied": applied, "plan": [item for item in plan if isinstance(item, dict)]}


def apply_request_in_privileged_worker(payload: object, config_path: Path, *, production=False) -> dict[str, object]:
    """Revalidate a monitor IPC request in the privileged broker."""
    if not isinstance(payload, dict) or set(payload) != {
        "schema", "request_id", "collection_status", "auth_evidence", "alerts",
    }:
        raise ValueError("automatic-response request schema is invalid")
    if (
        type(payload["schema"]) is not int
        or payload["schema"] != 1
        or payload["collection_status"] != "ok"
    ):
        raise ValueError("automatic-response request is unsupported or degraded")
    if not isinstance(payload["request_id"], str) or len(payload["request_id"]) != 64:
        raise ValueError("automatic-response request identifier is invalid")
    raw_evidence, raw_alerts = payload["auth_evidence"], payload["alerts"]
    if not isinstance(raw_evidence, list) or not isinstance(raw_alerts, list):
        raise ValueError("automatic-response evidence must be lists")
    if len(raw_evidence) + len(raw_alerts) > MAX_EVENTS:
        raise ValueError("automatic-response request exceeds event bounds")
    canonical = json.dumps(
        {"auth_evidence": raw_evidence, "alerts": raw_alerts},
        sort_keys=True, separators=(",", ":"), allow_nan=False,
    )
    if hashlib.sha256(canonical.encode()).hexdigest() != payload["request_id"]:
        raise ValueError("automatic-response request identifier does not match evidence")
    evidence_counts: dict[str, set[str]] = {}
    for raw in raw_evidence:
        if not isinstance(raw, dict) or not isinstance(raw.get("attributes"), dict):
            raise ValueError("authentication evidence is malformed")
        attributes = raw["attributes"]
        peer, fingerprint = attributes.get("peer_ip"), attributes.get("fingerprint")
        if not isinstance(peer, str) or not isinstance(fingerprint, str):
            raise ValueError("authentication evidence must include peer and fingerprint")
        if len(fingerprint) != 64 or any(char not in "0123456789abcdef" for char in fingerprint):
            raise ValueError("authentication evidence fingerprint format is invalid")
        evidence_counts.setdefault(peer, set()).add(fingerprint)
    for raw in raw_alerts:
        if not isinstance(raw, dict) or not isinstance(raw.get("attributes"), dict):
            raise ValueError("authentication burst alert is malformed")
        attributes = raw["attributes"]
        peer, claimed_count = attributes.get("peer_ip"), attributes.get("count")
        if not isinstance(peer, str) or isinstance(claimed_count, bool) or not isinstance(claimed_count, int):
            raise ValueError("authentication burst claim is malformed")
        if len(evidence_counts.get(peer, set())) < min(max(claimed_count, 3), 10_000):
            raise ValueError("authentication burst claim exceeds distinct supplied evidence")
    evidence = [_event_from_wire(item) for item in raw_evidence]
    alerts = [_event_from_wire(item) for item in raw_alerts]
    for event in evidence + alerts:
        if event.kind == "authentication_failure":
            peer = event.attributes.get("peer_ip")
            try:
                address = ipaddress.ip_address(peer) if isinstance(peer, str) else None
            except ValueError:
                address = None
            if address is None or not address.is_global:
                continue
            if not re.fullmatch(r"[0-9a-f]{64}", str(event.attributes.get("fingerprint", ""))):
                raise ValueError("authentication failure fingerprint is not a SHA-256 hex digest")
    if any(event.kind != "authentication_failure" for event in evidence):
        raise ValueError("automatic-response evidence contains an unsupported event")
    if any(event.kind != "authentication_burst" for event in alerts):
        raise ValueError("automatic-response alerts contain an unsupported event")
    config, policy = _policy(config_path)
    plan = build_temporary_block_plan(alerts + evidence, policy)
    if not plan:
        return {"applied": 0, "plan": []}
    if production:
        from .trusted_evidence import verify_and_reserve
        try:
            verify_and_reserve(plan, config)
        except Exception as exc:
            raise RuntimeError("Independent evidence verification failed") from exc
    applied = NftablesEnforcer(
        enabled=config.response.enforcement_enabled,
        user_approved=config.response.enforcement_approved,
        management_allowlist=config.response.management_allowlist,
        recovery_confirmed=config.response.recovery_confirmed,
        general_allowlist=config.allowlisted_ips,
        structured_readback=production,
    ).apply(plan)
    result = {"applied": applied, "plan": [{
        "address": item.address, "family": item.family,
        "timeout_seconds": item.timeout_seconds, "reason": item.reason,
        "evidence_count": item.evidence_count,
    } for item in plan]}
    return result


def _read_line(connection: socket.socket) -> bytes:
    request = bytearray()
    while len(request) <= MAX_REQUEST_BYTES:
        chunk = connection.recv(min(4096, MAX_REQUEST_BYTES + 1 - len(request)))
        if not chunk:
            break
        request.extend(chunk)
        if b"\n" in chunk:
            line, remainder = bytes(request).split(b"\n", 1)
            if remainder:
                raise ValueError("automatic-response request must contain one line")
            return line
    if len(request) > MAX_REQUEST_BYTES:
        raise ValueError("automatic-response request exceeds byte limit")
    raise ValueError("automatic-response request is incomplete")


def _reject_duplicate_keys(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result: dict[str, object] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate JSON object key")
        result[key] = value
    return result


def _reject_json_constant(value: str) -> None:
    raise ValueError(f"unsupported JSON constant: {value}")


def handle_connection(connection: socket.socket, *, config_path: Path, expected_uid: int, production=False) -> None:
    """Authenticate local caller by Unix peer credentials and return bounded output."""
    try:
        connection.settimeout(2.0)
        credentials = connection.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize("3i"))
        _pid, uid, _gid = struct.unpack("3i", credentials)
        if uid != expected_uid:
            raise PermissionError("response broker caller UID is not authorized")
        request = json.loads(
            _read_line(connection),
            object_pairs_hook=_reject_duplicate_keys,
            parse_constant=_reject_json_constant,
        )
        worker_result = (apply_request_in_privileged_worker(request, config_path, production=True)
                         if production else apply_request_in_privileged_worker(request, config_path))
        worker_plan = worker_result.get("plan")
        if not isinstance(worker_plan, (list, tuple)) or not all(isinstance(item, dict) for item in worker_plan):
            raise RuntimeError("automatic-response worker returned an invalid plan")
        response = {"ok": True, **worker_result}
    except SystemExit:
        raise
    except (
        OSError, ValueError, PermissionError, RuntimeError,
        json.JSONDecodeError, RecursionError, TimeoutError,
    ) as exc:
        response = {"ok": False, "error": exc.__class__.__name__}
    response_plan = response.get("plan")

    if isinstance(response_plan, list) and response.get("ok") and response.get("applied", 0):
        try:
            if production:
                from .response_ledger import append_response_audit
                append_response_audit(response_plan)
            else:
                _append_applied_audit(
                    config_path,
                    response_plan,
                    _config_digest(config_path),
                )
        except (OSError, RuntimeError, ValueError) as exc:
            print(json.dumps({
                "event": "response_audit_failed",
                "detail": str(exc),
                "error": type(exc).__name__,
                "firewall_action_may_be_active": True,
            }), file=sys.stderr, flush=True)

            response = {
                "ok": False,
                "error": "AppliedActionAuditFailed",
            }

    if response.get("ok") and response.get("applied", 0):
        for item in response.get("plan", []):
            print(json.dumps({
                "event": "temporary_source_block_applied",
                "address": item.get("address"),
                "reason": item.get("reason"),
                "ttl_seconds": item.get("timeout_seconds"),
                "evidence_count": item.get("evidence_count"),
            }, separators=(",", ":")), flush=True)

    encoded = json.dumps(
        response, separators=(",", ":")
    ).encode("utf-8") + b"\n"

    if len(encoded) > MAX_REQUEST_BYTES:
        raise RuntimeError("broker response exceeds byte limit")

    connection.sendall(encoded)


def serve_socket_activated(config_path: Path) -> int:
    if os.geteuid() != 0:
        raise PermissionError("response broker must run as root under its restricted systemd unit")
    service_uid = pwd.getpwnam("serverroamer").pw_uid
    if os.environ.get("LISTEN_FDNAMES") != "response-broker":
        raise PermissionError("activated socket descriptor name is not the expected broker socket")
    listener = socket_module.fromfd(3, socket_module.AF_UNIX, socket_module.SOCK_STREAM)
    if listener.getsockname() != str(SOCKET_PATH):
        listener.close()
        raise PermissionError("activated descriptor is not the configured ServerRoamer response socket")
    listener.set_inheritable(False)
    listener.settimeout(1.0)
    stopping = False

    def stop(_signum: int, _frame: object) -> None:
        nonlocal stopping
        stopping = True

    old_term = signal.signal(signal.SIGTERM, stop)
    try:
        while not stopping:
            try:
                connection, _ = listener.accept()
            except TimeoutError:
                continue
            with connection:
                connection.settimeout(2.0)
                try:
                    handle_connection(
                        connection,
                        config_path=config_path,
                        expected_uid=service_uid,
                        production=True,
                    )
                except OSError as exc:
                    print(json.dumps({
                        "event": "broker_connection_failed",
                        "error": type(exc).__name__,
                    }), file=sys.stderr, flush=True)
    finally:
        listener.close()
        signal.signal(signal.SIGTERM, old_term)
    return 0


def main() -> int:
    if len(sys.argv) != 3 or sys.argv[1] != "--socket-activated":
        raise SystemExit("usage: python -m serverroamer.automatic_response --socket-activated CONFIG")
    if os.environ.get("LISTEN_PID") != str(os.getpid()) or os.environ.get("LISTEN_FDS") != "1":
        raise SystemExit("response broker requires exactly one systemd-activated Unix socket")
    return serve_socket_activated(Path(sys.argv[2]))


if __name__ == "__main__":
    raise SystemExit(main())
