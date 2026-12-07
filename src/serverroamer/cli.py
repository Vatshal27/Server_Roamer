"""One-shot and continuous observer with separately gated response application."""
from __future__ import annotations

import argparse
import importlib
import json
import os as os_utils
import shutil
import signal
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

from .automatic_response import apply_automatic_response
from .collectors import (
    collect_access_requests,
    collect_auth_failures,
    collect_host_identity,
    collect_journald_auth_failures,
    collect_listening_sockets,
    collect_system_resources,
)
from .config import ConfigError, load_config
from .detection import (
    apply_alert_cooldown,
    detect_auth_bursts,
    detect_http_request_bursts,
    detect_new_listeners,
    detect_resource_pressure,
    detect_security_update_alerts,
    detect_storage_pressure,
)
from .models import SecurityEvent
from .gateway_events import fresh_denials
from .extended_monitor import evaluate_extended, extended_cooldown
from .behavioral_integration import evaluate_behavior
from .response import NftablesEnforcer, NftablesResponsePolicy, build_temporary_block_plan, render_nftables_plan
from .security_scan import (
    collect_application_vulnerability_inventory,
    collect_host_vulnerability_inventory,
    collect_security_update_status,
)
from .site_inventory import SiteInventory, inventory_sites
from .store import Store

_STOP_REQUESTED = False
_MONITOR_HEARTBEAT_SECONDS = 300.0
_MONITOR_LOG_MIN_INTERVAL_SECONDS = 60.0


def _should_emit_monitor_summary(result: dict[str, Any], *, last_emitted: float, now: float) -> bool:
    """Emit immediately on notable state, otherwise no faster than heartbeat."""
    elapsed = now - last_emitted
    if last_emitted <= 0.0 or elapsed >= _MONITOR_HEARTBEAT_SECONDS:
        return True
    if elapsed < _MONITOR_LOG_MIN_INTERVAL_SECONDS:
        return False
    return bool(
        result.get("collection_status") != "ok"
        or result.get("source_errors", 0) != 0
        or result.get("audit_status") != "ok"
        or result.get("alerts")
        or result.get("extended_monitor", {}).get("status") == "degraded"
    )


def _should_emit_configuration_notice(kind: str, *, last_emitted: float, now: float) -> bool:
    """Rate-limit repeated identical reload/error notices without hiding recovery."""
    return kind == "configuration_reloaded" or last_emitted <= 0.0 or now - last_emitted >= _MONITOR_HEARTBEAT_SECONDS


def _request_stop(_signum: int, _frame: object) -> None:
    global _STOP_REQUESTED
    _STOP_REQUESTED = True


def run_once(config_path: Path, *, scan_dependencies: bool = False) -> dict[str, Any]:
    return _run_snapshot(config_path, scan_dependencies=scan_dependencies, persist=True, include_response_evidence=True)


def _run_snapshot(
    config_path: Path, *, scan_dependencies: bool = False, persist: bool,
    include_response_evidence: bool = False,
) -> dict[str, Any]:
    config = load_config(config_path)
    store = Store(config.state_path, config.audit_path, max_audit_bytes=config.max_audit_bytes, audit_retention_policy=config.audit_retention_policy, acknowledge_audit_data_loss=config.audit_retention_acknowledge_data_loss)
    previous = store.load_state()
    now = time.time()
    previous_scan = previous.get("security_scan_last_attempt", 0)
    if not isinstance(previous_scan, (int, float)) or isinstance(previous_scan, bool) or previous_scan < 0 or previous_scan > now + 300:
        previous_scan = 0
    scan_interval = config.security_scan_interval_hours * 3600
    previous_scan_status = previous.get("security_scan_status")
    retry_after = min(scan_interval, 3600) if previous_scan_status == "unavailable" else scan_interval
    should_scan = config.security_scan_enabled and (previous_scan == 0 or now - previous_scan >= retry_after)
    scan_status = "disabled" if not config.security_scan_enabled else str(previous.get("security_scan_status", "pending"))
    if config.security_scan_enabled and not should_scan:
        scan_status = "unavailable" if previous_scan_status == "unavailable" else "deferred"
    events = collect_auth_failures(config)
    source_errors = sum(1 for event in events if event.kind == "collector_unavailable")
    if config.journald_enabled:
        journal_events, journal_available = collect_journald_auth_failures(max_events=config.max_events_per_cycle - len(events))
        events.extend(journal_events)
        source_errors += 0 if journal_available else 1
    remaining_events = max(0, config.max_events_per_cycle - len(events))
    access = collect_access_requests(config.access_logs, max_events=remaining_events,
                                     include_web_indicators=config.extended_monitor.web_indicators)
    source_errors += sum(1 for event in access if event.kind == "collector_unavailable")
    events.extend(access)
    resource_events = collect_system_resources()
    source_errors += sum(1 for event in resource_events if event.kind == "collector_unavailable")
    events.extend(resource_events)
    sockets = collect_listening_sockets() if config.inventory_ports_enabled else []
    source_errors += sum(1 for event in sockets if event.kind == "collector_unavailable")
    events.extend(sockets)
    try:
        audit_info = config.audit_path.lstat()
        audit_size = audit_info.st_size if audit_info.st_nlink == 1 and config.audit_path.is_file() else None
    except OSError:
        audit_size = None
    try:
        disk_info = shutil.disk_usage(config.state_path.parent)
        disk_free, disk_total = disk_info.free, disk_info.total
    except OSError:
        disk_free = None
        disk_total = None
    storage_alerts = detect_storage_pressure(
        audit_bytes=audit_size,
        audit_limit_bytes=config.max_audit_bytes,
        disk_free_bytes=disk_free,
        disk_total_bytes=disk_total,
    )
    security_status = []
    if should_scan:
        security_status = collect_security_update_status()
        if any(event.kind == "collector_unavailable" for event in security_status):
            scan_status = "unavailable"
        elif any(event.attributes.get("inventory_status") == "partial" for event in security_status):
            scan_status = "partial"
            source_errors += 1
        else:
            scan_status = "complete"
        previous["security_scan_last_attempt"] = now
        previous["security_scan_status"] = scan_status
        source_errors += sum(1 for event in security_status if event.kind == "collector_unavailable")
        events.extend(security_status)
    dependency_status: list[SecurityEvent] = []
    dependency_scan_status = "disabled"
    if scan_dependencies:
        requirements_path = config.dependency_requirements
        previous_dependency_scan = previous.get("dependency_scan_last_attempt", 0)
        if not isinstance(previous_dependency_scan, (int, float)) or isinstance(previous_dependency_scan, bool) or previous_dependency_scan < 0 or previous_dependency_scan > now + 300:
            previous_dependency_scan = 0
        dependency_scan_due = previous_dependency_scan == 0 or now - previous_dependency_scan >= 24 * 3600
        if not dependency_scan_due:
            dependency_status = []
            dependency_scan_status = str(previous.get("dependency_scan_status", "deferred"))
        elif requirements_path is not None and requirements_path.exists():
            dependency_status = collect_application_vulnerability_inventory(requirements_path)
            previous["dependency_scan_last_attempt"] = now
            dependency_scan_status = "unavailable" if any(event.kind == "collector_unavailable" for event in dependency_status) else "complete"
            previous["dependency_scan_status"] = dependency_scan_status
            source_errors += sum(1 for event in dependency_status if event.kind == "collector_unavailable")
            events.extend(dependency_status)
        else:
            dependency_status = [SecurityEvent.create(source="application_dependency_scan", kind="collector_unavailable", severity="warning", message="No requirements file is configured for application dependency auditing.", attributes={"source": "application_dependency_scan", "reason": "requirements_file_missing"})]
            previous["dependency_scan_last_attempt"] = now
            dependency_scan_status = "unavailable"
            previous["dependency_scan_status"] = dependency_scan_status
            source_errors += 1

    prior_auth_fingerprints: set[str] = set()
    for item in previous.get("auth_history", []):
        if isinstance(item, dict) and isinstance(item.get("fingerprint"), str):
            prior_auth_fingerprints.add(item["fingerprint"])
    auth_alerts, auth_history = detect_auth_bursts(
        events, config, history=previous.get("auth_history", [])
    )
    alerts = list(auth_alerts)
    request_alerts, request_history = detect_http_request_bursts(
        access, config, history=previous.get("request_history", [])
    )
    alerts.extend(request_alerts)
    alerts.extend(detect_resource_pressure(events))
    alerts.extend(storage_alerts)
    alerts.extend(detect_security_update_alerts(security_status))
    alerts.extend(
        SecurityEvent.create(
            source="detection.application_dependencies",
            kind="application_dependency_vulnerability",
            severity="high",
            message="A declared Python dependency version has a matching advisory; review and update through the project’s normal release process.",
            attributes={key: value for key, value in event.attributes.items() if key in {"package", "installed_version", "vulnerability_id", "fix_versions", "action", "not_a_cve_exploitability_verdict"}},
        )
        for event in dependency_status if event.kind == "application_dependency_vulnerability"
    )
    previous_listeners = {
        (str(item[0]), str(item[1]), int(item[2]))
        for item in previous.get("listeners", [])
        if isinstance(item, list) and len(item) == 3
    }
    alerts.extend(detect_new_listeners(sockets, previous_listeners))
    alerts, cooldown_state = apply_alert_cooldown(
        alerts, previous.get("alert_cooldowns", {}), config.alert_cooldown_seconds
    )
    response_result: dict[str, object] = {"applied": 0, "plan": []}
    response_armed = (
        include_response_evidence
        and config.response.enabled
        and config.response.enforcement_enabled
        and config.response.enforcement_approved
    )
    if response_armed and not source_errors:
        if os_utils.environ.get("SERVERROAMER_ENABLE_NFTABLES_BLOCKING") != "I_ACKNOWLEDGE_TEMPORARY_SOURCE_BLOCKING":
            source_errors += 1
            alerts.append(SecurityEvent.create(
                source="response.policy", kind="response_enforcement_unavailable", severity="warning",
                message="Automatic response approval gate is absent; monitor remains alert-only.",
            ))
        else:
            try:
                response_result = apply_automatic_response(
                    config_path,
                    events=events + alerts,
                    collection_status="ok",
                )
            except PermissionError:
                source_errors += 1
                alerts.append(SecurityEvent.create(
                    source="response.policy", kind="response_enforcement_unavailable", severity="warning",
                    message="Automatic response approval gate is absent; monitor remains alert-only.",
                ))
            except (OSError, RuntimeError, ValueError) as exc:
                source_errors += 1
                alerts.append(SecurityEvent.create(
                    source="response.broker", kind="response_enforcement_failed", severity="high",
                    message="Automatic response failed closed; inspect the broker journal.",
                    attributes={"error_type": type(exc).__name__},
                ))
    elif response_armed:
        alerts.append(SecurityEvent.create(
            source="response.policy", kind="response_enforcement_skipped", severity="warning",
            message="Automatic response skipped because this monitor cycle has degraded collection.",
            attributes={"source_errors": source_errors},
        ))
    # Extended telemetry cannot authorize or suppress existing broker decisions.
    # Run its cooldown separately so advisory observations do not share auth keys.
    extended_alerts, extended_status = evaluate_extended(config, access)
    extended_alerts, extended_cooldown_state = extended_cooldown(
        extended_alerts, previous.get("extended_cooldowns", {}), config.alert_cooldown_seconds
    )
    alerts.extend(extended_alerts)
    action_plan = response_result.get("plan", [])
    listeners = sorted({(str(event.attributes.get("protocol")), str(event.attributes.get("local_address", "")), int(event.attributes.get("port", 0))) for event in sockets if event.kind == "listening_socket_observed"})
    next_state = {"listeners": [list(item) for item in listeners], "request_history": request_history, "auth_history": auth_history, "alert_cooldowns": cooldown_state, "security_scan_last_attempt": previous.get("security_scan_last_attempt", 0), "security_scan_status": previous.get("security_scan_status", "disabled"), "dependency_scan_last_attempt": previous.get("dependency_scan_last_attempt", 0), "dependency_scan_status": previous.get("dependency_scan_status", "disabled")}
    next_state["extended_cooldowns"] = extended_cooldown_state
    # Keep the audit focused on fresh security evidence, not a repeated sample of
    # every socket and host gauge on every monitor tick. This avoids predictable
    # audit exhaustion while retaining new auth records, scheduled scan results,
    # and the resulting alerts. Full raw request logs are deliberately excluded.
    persisted_events = [
        event for event in events
        if (event.kind == "authentication_failure" and event.attributes.get("fingerprint") not in prior_auth_fingerprints)
        or event.kind in {"security_update_status", "host_package_support_inventory", "application_dependency_vulnerability", "application_dependency_scan_complete"}
    ]
    gateway_denials, gateway_ids = fresh_denials(access, previous.get("gateway_denial_ids", []))
    persisted_events.extend(gateway_denials)
    next_state["gateway_denial_ids"] = gateway_ids
    action_plan = response_result.get("plan", [])
    if response_result.get("applied") and isinstance(action_plan, list):
        alerts.extend(
            SecurityEvent.create(
                source="response.nftables", kind="temporary_source_block_applied",
                severity="warning",
                message="A qualified authentication-burst source was temporarily blocked.",
                attributes={key: item[key] for key in (
                    "address", "family", "timeout_seconds", "reason", "evidence_count",
                ) if key in item},
            )
            for item in action_plan if isinstance(item, dict)
        )
    audit_status = "ok"
    if persist:
        try:
            store.append_audit(persisted_events + [
                event for event in alerts
                if event.kind != "temporary_source_block_applied"
            ])
        except OSError as exc:
            if "size limit" not in str(exc).lower():
                raise
            audit_status = "full"
        try:
            from .unique_audit import UniqueAudit

            unique_audit = UniqueAudit(
                config.audit_path.parent / "audit_unique.jsonl"
            )

            unique_audit.append(
                persisted_events + [
                    event for event in alerts
                    if event.kind != "temporary_source_block_applied"
                ]
            )
        except (OSError, ValueError, RuntimeError, KeyError) as exc:
            print(json.dumps({
                "event": "unique_audit_failed",
                "error": str(exc),
            }), file=sys.stderr, flush=True)

        store.save_state(next_state)
    source_errors += audit_status != "ok"

    behavioral_result = evaluate_behavior(
        config,
        events,
        alerts,
        source_errors=source_errors,
    )
    return {
        "mode": "alert_only",
        "host": collect_host_identity(),
        "events_collected": len(events),
        "behavioral_detection": behavioral_result,
        "extended_monitor": extended_status,
        "scan_status": scan_status,
        "dependency_scan_status": dependency_scan_status,
        "audit_status": audit_status,
        "source_errors": source_errors,
        "collection_status": "degraded" if source_errors else "ok",
        "alerts": [event.to_dict() for event in alerts],
        **({
            "response_candidates": [event.to_dict() for event in alerts if event.kind == "authentication_burst" and event.severity == "high"],
            "response_auth_evidence": [event.to_dict() for event in events if event.kind == "authentication_failure"],
        } if include_response_evidence else {}),
        "firewall_changes": (
            response_result.get("applied", 0)
            if isinstance(response_result.get("applied", 0), int)
            and not isinstance(response_result.get("applied", 0), bool) else 0
        ),
        "note": "Approved temporary source response applied; see audit events." if response_result.get("applied") else "Automatic source response is disabled or no qualifying source was detected; no firewall change was made.",
        "protection_guarantee": False,
        "protection_scope": "Monitoring can miss attacks; logs, procfs and package metadata are incomplete signals. Automatic firewall response is available only when explicitly approved and brokered; no guarantee is provided.",
    }


def run_forever(config_path: Path, *, scan_dependencies: bool = False) -> None:
    global _STOP_REQUESTED
    _STOP_REQUESTED = False
    old_int = signal.signal(signal.SIGINT, _request_stop)
    old_term = signal.signal(signal.SIGTERM, _request_stop)
    config_signature = None
    last_summary_emitted = -1.0
    config_notice_times: dict[str, float] = {}
    try:
        while not _STOP_REQUESTED:
            started = time.monotonic()
            try:
                result = run_once(config_path, scan_dependencies=scan_dependencies)
                if _should_emit_monitor_summary(result, last_emitted=last_summary_emitted, now=time.monotonic()):
                    print(json.dumps(result, separators=(",", ":")), file=sys.stderr, flush=True)
                    last_summary_emitted = time.monotonic()
            except RuntimeError as exc:
                print(json.dumps({"mode": "alert_only", "cycle_error": type(exc).__name__, "collection_status": "degraded", "firewall_changes": 0}), file=sys.stderr, flush=True)
            except (ConfigError, OSError) as exc:
                print(json.dumps({"mode": "alert_only", "cycle_error": str(exc.__class__.__name__), "cycle_error_detail": str(exc)[:512], "collection_status": "degraded", "firewall_changes": 0}), file=sys.stderr, flush=True)
            try:
                config = load_config(config_path)
            except ConfigError as exc:
                now = time.monotonic()
                if _should_emit_configuration_notice("invalid", last_emitted=config_notice_times.get("invalid", 0.0), now=now):
                    print(json.dumps({"mode": "alert_only", "configuration_error": str(exc), "monitoring_paused": True}), file=sys.stderr, flush=True)
                    config_notice_times["invalid"] = now
                while not _STOP_REQUESTED:
                    time.sleep(1)
                    try:
                        config = load_config(config_path)
                        break
                    except ConfigError:
                        continue
                if _STOP_REQUESTED:
                    return
            try:
                signature = (config_path.stat().st_ino, config_path.stat().st_mtime_ns, config_path.stat().st_size)
            except OSError as exc:
                now = time.monotonic()
                if _should_emit_configuration_notice("missing", last_emitted=config_notice_times.get("missing", 0.0), now=now):
                    print(json.dumps({"mode": "alert_only", "configuration_error": exc.__class__.__name__, "monitoring_paused": True}), file=sys.stderr, flush=True)
                    config_notice_times["missing"] = now
                while not _STOP_REQUESTED:
                    time.sleep(1)
                    try:
                        config_path.stat()
                        break
                    except OSError:
                        continue
                if _STOP_REQUESTED:
                    return
                continue
            if signature != config_signature:
                config_signature = signature
                if _should_emit_configuration_notice("configuration_reloaded", last_emitted=0.0, now=time.monotonic()):
                    print(json.dumps({"mode": "alert_only", "configuration_reloaded": True}, separators=(",", ":")), file=sys.stderr, flush=True)
                config_notice_times.pop("invalid", None)
                config_notice_times.pop("missing", None)
            remaining = max(0.0, config.interval_seconds - (time.monotonic() - started))
            deadline = time.monotonic() + remaining
            while not _STOP_REQUESTED and time.monotonic() < deadline:
                time.sleep(min(0.5, deadline - time.monotonic()))
    finally:
        signal.signal(signal.SIGINT, old_int)
        signal.signal(signal.SIGTERM, old_term)


def main() -> int:
    parser = argparse.ArgumentParser(prog="serverroamer", description="Local Linux server observer with integrity-protected audit logs")
    parser.add_argument("--config", type=Path, default=Path("config.json"))
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--once", action="store_true", help="Collect one bounded snapshot (default)")
    mode.add_argument("--monitor", action="store_true", help="Continuously collect snapshots until SIGINT/SIGTERM")
    mode.add_argument("--status", action="store_true", help="Show last saved observer state without collecting new host data")
    mode.add_argument("--verify-audit", action="store_true", help="Verify local audit hash chain and protected checkpoint")
    mode.add_argument("--audit-retention-status", action="store_true", help="Show read-only local audit and sealed-archive retention status; no changes are made")
    mode.add_argument("--rotate-audit", action="store_true", help="Verify and seal the current audit before starting a new chain")
    parser.add_argument("--retain-audit-archives", type=int, default=3, help="Maximum sealed local audit archives to keep (default: 3); rotation stops at the cap rather than deleting evidence")
    mode.add_argument("--sync-audit-worm", action="store_true", help="Sync sealed audit segments to configured S3 Object Lock COMPLIANCE storage")
    mode.add_argument("--verify-audit-worm", action="store_true", help="Verify the configured remote immutable checkpoint and segment")
    mode.add_argument("--inventory-sites", action="store_true", help="Count configured Nginx/Apache/Caddy virtual hosts from approved local config roots")
    mode.add_argument("--list-ports", action="store_true", help="Inventory TCP/UDP listeners and bound sockets without changing firewall rules")
    mode.add_argument("--security-status", action="store_true", help="Run a read-only OS security-update inventory now")
    mode.add_argument("--package-support-status", action="store_true", help="Show Ubuntu package support/coverage counts (not a CVE scanner)")
    mode.add_argument("--audit-dependencies", type=Path, metavar="REQUIREMENTS", help="Audit an explicitly named Python requirements/lock file with pip-audit (read-only, no installation)")
    mode.add_argument("--monitor-with-dependency-scan", action="store_true", help="Run monitor mode and audit requirements every 24 hours; requires a readable requirements file and installed pip-audit")
    mode.add_argument("--plan-response", action="store_true", help="Generate dry-run temporary block candidates from the current alert snapshot; no rules are applied")
    mode.add_argument("--apply-response", action="store_true", help="Apply a one-shot temporary auth-source block when explicit approvals and rollback watchdog checks pass")
    mode.add_argument("--diagnose", action="store_true", help="Run read-only bounded diagnostics for log sources, state/audit permissions, and collectors")
    args = parser.parse_args()
    try:
        load_config(args.config)  # fail closed before starting the loop
        if args.status:
            config = load_config(args.config)
            state = Store(config.state_path, config.audit_path, max_audit_bytes=config.max_audit_bytes, audit_retention_policy=config.audit_retention_policy, acknowledge_audit_data_loss=config.audit_retention_acknowledge_data_loss).load_state()
            print(json.dumps({"mode": "alert_only", "last_state": state, "firewall_changes": 0}, indent=2))
        elif args.verify_audit:
            config = load_config(args.config)
            result = Store(config.state_path, config.audit_path, max_audit_bytes=config.max_audit_bytes, audit_retention_policy=config.audit_retention_policy, acknowledge_audit_data_loss=config.audit_retention_acknowledge_data_loss).verify_audit()
            print(json.dumps(result, indent=2))
            if not result["valid"]:
                return 3
        elif args.audit_retention_status:
            config = load_config(args.config)
            result = Store(config.state_path, config.audit_path, max_audit_bytes=config.max_audit_bytes, audit_retention_policy=config.audit_retention_policy, acknowledge_audit_data_loss=config.audit_retention_acknowledge_data_loss).audit_retention_status()
            print(json.dumps(result, indent=2))
            if not result["audit_valid"]:
                return 3
        elif args.rotate_audit:
            config = load_config(args.config)
            archive = Store(config.state_path, config.audit_path, max_audit_bytes=config.max_audit_bytes, audit_retention_policy=config.audit_retention_policy, acknowledge_audit_data_loss=config.audit_retention_acknowledge_data_loss).rotate_audit(retain=args.retain_audit_archives)
            print(json.dumps({"rotated": True, "archive": str(archive), "mode": "alert_only"}, indent=2))
        elif args.sync_audit_worm:
            config = load_config(args.config)
            if not config.remote_worm_enabled:
                raise ConfigError("remote_worm.enabled must be true before syncing.")
            if not config.remote_worm_bucket or not config.remote_worm_region:
                raise ConfigError("remote_worm.bucket and remote_worm.region are required before syncing.")
            try:
                boto3 = importlib.import_module("boto3")
                from .remote_worm import S3ObjectLockWorm
            except ImportError as exc:
                raise ConfigError("Install the optional remote-worm extra to use S3 Object Lock.") from exc
            client_kwargs = {"region_name": config.remote_worm_region, "endpoint_url": config.remote_worm_endpoint_url}
            if config.remote_worm_access_key_env and config.remote_worm_secret_key_env:
                import os

                access_key = os.environ.get(config.remote_worm_access_key_env)
                secret_key = os.environ.get(config.remote_worm_secret_key_env)
                if not access_key or not secret_key:
                    raise ConfigError("Configured remote WORM credential environment variables are missing.")
                client_kwargs.update({"aws_access_key_id": access_key, "aws_secret_access_key": secret_key})
            client = boto3.client("s3", **client_kwargs)
            worm = S3ObjectLockWorm(client=client, bucket=config.remote_worm_bucket, region=config.remote_worm_region, prefix=config.remote_worm_prefix, retention_days=config.remote_worm_retention_days)
            store = Store(config.state_path, config.audit_path, max_audit_bytes=config.max_audit_bytes, audit_retention_policy=config.audit_retention_policy, acknowledge_audit_data_loss=config.audit_retention_acknowledge_data_loss)
            cursor = config.state_path.with_name("remote-worm-delivery.json")
            results = store.sync_sealed_audits(worm, cursor, max_bytes=config.max_audit_bytes)
            print(json.dumps({"uploaded_segments": results, "mode": "alert_only"}, indent=2))
        elif args.verify_audit_worm:
            config = load_config(args.config)
            if not config.remote_worm_enabled:
                raise ConfigError("remote_worm.enabled must be true before remote verification.")
            if not config.remote_worm_bucket or not config.remote_worm_region:
                raise ConfigError("remote_worm.bucket and remote_worm.region are required before verification.")
            try:
                boto3 = importlib.import_module("boto3")
                from .remote_worm import S3ObjectLockWorm
            except ImportError as exc:
                raise ConfigError("Install the optional remote-worm extra to use S3 Object Lock.") from exc
            client_kwargs = {"region_name": config.remote_worm_region, "endpoint_url": config.remote_worm_endpoint_url}
            if config.remote_worm_access_key_env and config.remote_worm_secret_key_env:
                import os

                access_key = os.environ.get(config.remote_worm_access_key_env)
                secret_key = os.environ.get(config.remote_worm_secret_key_env)
                if not access_key or not secret_key:
                    raise ConfigError("Configured remote WORM credential environment variables are missing.")
                client_kwargs.update({"aws_access_key_id": access_key, "aws_secret_access_key": secret_key})
            client = boto3.client("s3", **client_kwargs)
            worm = S3ObjectLockWorm(client=client, bucket=config.remote_worm_bucket, region=config.remote_worm_region, prefix=config.remote_worm_prefix, retention_days=config.remote_worm_retention_days)
            print(json.dumps(worm.verify_checkpoint(), indent=2))
        elif args.list_ports:
            config = load_config(args.config)
            if not config.inventory_ports_enabled:
                raise ConfigError("inventory.ports_enabled must be true before listing local port sockets.")
            events = collect_listening_sockets()
            unavailable = [event for event in events if event.kind == "collector_unavailable"]
            sockets = [event for event in events if event.kind == "listening_socket_observed"]
            report = {
                "inventory_complete": not unavailable,
                "listener_count": len(sockets),
                "listening_sockets": [event.to_dict()["attributes"] for event in sockets],
                "collection_errors": [event.to_dict()["attributes"] for event in unavailable],
                "firewall_changes": 0,
                "note": "Socket inventory is namespace-local. It does not establish external reachability and does not close or block any port.",
            }
            print(json.dumps(report, indent=2))
            if unavailable:
                return 5
        elif args.security_status:
            scan_events = collect_security_update_status()
            partial_inventory = any(event.attributes.get("inventory_status") == "partial" for event in scan_events)
            print(json.dumps({"status": "partial" if partial_inventory else "complete", "events": [event.to_dict() for event in scan_events], "note": "OS package update inventory only; not an application CVE scan and no packages are installed."}, indent=2))
            if any(event.kind == "collector_unavailable" or event.attributes.get("inventory_status") == "partial" for event in scan_events):
                if not partial_inventory or any(event.kind == "collector_unavailable" for event in scan_events):
                    return 5
        elif args.package_support_status:
            inventory_events = collect_host_vulnerability_inventory()
            print(json.dumps({"events": [event.to_dict() for event in inventory_events], "note": "Package support coverage only; does not identify application vulnerabilities or exploitability."}, indent=2))
            if any(event.kind == "collector_unavailable" for event in inventory_events):
                return 5
        elif args.audit_dependencies:
            dependency_events = collect_application_vulnerability_inventory(args.audit_dependencies)
            print(json.dumps({"events": [event.to_dict() for event in dependency_events], "note": "Scans only the explicitly supplied Python requirements file; no packages are installed. Findings depend on the advisory database being reachable and current."}, indent=2))
            if any(event.kind == "collector_unavailable" for event in dependency_events):
                return 5
        elif args.plan_response or args.apply_response:
            config = load_config(args.config)
            if args.apply_response:
                if os_utils.environ.get("SERVERROAMER_ENABLE_NFTABLES_BLOCKING") != "I_ACKNOWLEDGE_TEMPORARY_SOURCE_BLOCKING":
                    raise ConfigError("Set SERVERROAMER_ENABLE_NFTABLES_BLOCKING=I_ACKNOWLEDGE_TEMPORARY_SOURCE_BLOCKING for this one invocation.")
                if not config.response.enabled:
                    raise ConfigError("--apply-response requires response.enabled=true.")
                if not config.response.enforcement_enabled or not config.response.enforcement_approved:
                    raise ConfigError("--apply-response requires explicit response.enforcement_enabled and enforcement_approved config flags.")
                if not config.response.recovery_confirmed or not config.response.management_allowlist:
                    raise ConfigError("--apply-response requires an explicit management CIDR and confirmed out-of-band recovery method.")
            result = _run_snapshot(
                args.config,
                persist=not args.apply_response,
                include_response_evidence=args.apply_response,
            )
            # Applying uses the same per-cycle broker call as monitor mode.
            policy = NftablesResponsePolicy(
                enabled=config.response.enabled,
                dry_run=True,
                ttl_seconds=config.response.ttl_seconds,
                allowlisted_ips=config.allowlisted_ips,
                minimum_auth_failures=config.response.minimum_auth_failures,
                minimum_http_requests=config.response.minimum_http_requests,
                management_allowlist=config.response.management_allowlist,
                recovery_confirmed=config.response.recovery_confirmed,
            )
            parsed_alerts = [
                SecurityEvent(
                    timestamp=item["timestamp"], source=item["source"], kind=item["kind"],
                    severity=item["severity"], message=item["message"], attributes=item["attributes"],
                )
                for item in result["alerts"]
                if isinstance(item, dict) and {"timestamp", "source", "kind", "severity", "message", "attributes"} <= set(item)
            ]
            if args.apply_response and result.get("collection_status") != "ok":
                raise ConfigError("--apply-response refuses to block when the current collection cycle is degraded.")
            plan = build_temporary_block_plan(parsed_alerts + [
                SecurityEvent(
                    timestamp=item["timestamp"], source=item["source"], kind=item["kind"],
                    severity=item["severity"], message=item["message"], attributes=item["attributes"],
                )
                for item in result.get("response_auth_evidence", [])
                if isinstance(item, dict) and {"timestamp", "source", "kind", "severity", "message", "attributes"} <= set(item)
            ], policy)
            if args.apply_response:
                recovery_confirmed = config.response.recovery_confirmed
                if not recovery_confirmed:
                    raise ConfigError("--apply-response requires a confirmed out-of-band recovery method before applying firewall rules.")
                if not plan:
                    applied = 0
                    print(json.dumps({"mode": "blocking", "plan": [], "rendered_nftables": "", "firewall_changes": 0, "firewall_commands_executed": 0, "note": "No qualified authentication source; no firewall command executed."}, indent=2))
                    return 0
                applied = NftablesEnforcer(enabled=True, user_approved=True, management_allowlist=config.response.management_allowlist, recovery_confirmed=recovery_confirmed, general_allowlist=config.allowlisted_ips).apply(plan)
                print(json.dumps({"mode": "blocking", "plan": [{"address": item.address, "family": item.family, "table": item.table, "set_name": item.set_name, "timeout_seconds": item.timeout_seconds, "reason": item.reason, "evidence_count": item.evidence_count} for item in plan], "rendered_nftables": render_nftables_plan(plan), "firewall_changes": applied, "firewall_commands_executed": 1 if plan else 0, "note": "Temporary source blocks applied only to the ServerRoamer-owned table." if applied else "No qualified sources to block."}, indent=2))
            else:
                print(json.dumps({"mode": "dry_run_only", "plan": [{"address": item.address, "family": item.family, "table": item.table, "set_name": item.set_name, "timeout_seconds": item.timeout_seconds, "reason": item.reason, "evidence_count": item.evidence_count} for item in plan], "rendered_nftables": render_nftables_plan(plan), "firewall_changes": 0, "firewall_commands_executed": 0, "note": "This is a review proposal only; no nftables commands are executed."}, indent=2))
        elif args.diagnose:
            config = load_config(args.config)
            store = Store(config.state_path, config.audit_path, max_audit_bytes=config.max_audit_bytes, audit_retention_policy=config.audit_retention_policy, acknowledge_audit_data_loss=config.audit_retention_acknowledge_data_loss)
            audit = store.verify_audit()
            audit_bytes = audit.get("bytes", 0) if isinstance(audit.get("bytes", 0), int) else 0
            audit_capacity_remaining = max(0, config.max_audit_bytes - audit_bytes)
            try:
                state_disk_free = shutil.disk_usage(config.state_path.parent).free
            except OSError:
                state_disk_free = None
            enabled_paths = [("auth_log", config.auth_log_path)] if config.auth_log_enabled else []
            enabled_paths.extend((item.source_type, item.path) for item in config.access_logs if item.enabled)
            log_sources = [{"source": name, "path": str(path), "exists": path.exists(), "readable": os_utils.access(path, os_utils.R_OK) if path.exists() else False, "regular_file": path.is_file() if path.exists() else False} for name, path in enabled_paths]
            collectors = {
                "auth_log": "disabled" if not config.auth_log_enabled else "available" if any(row["source"] == "auth_log" and row["readable"] and row["regular_file"] for row in log_sources) else "unavailable",
                "ports": "complete" if not any(event.kind == "collector_unavailable" for event in collect_listening_sockets()) else "unavailable",
                "resources": "complete" if not any(event.kind == "collector_unavailable" for event in collect_system_resources()) else "unavailable",
            }
            logs_ok = all(row["readable"] and row["regular_file"] for row in log_sources)
            status = "ok" if audit.get("valid") and audit_capacity_remaining > 0 and logs_ok and "unavailable" not in collectors.values() else "degraded"
            print(json.dumps({"diagnostic_status": status, "audit": audit, "audit_capacity_remaining_bytes": audit_capacity_remaining, "state_disk_free_bytes": state_disk_free, "log_sources": log_sources, "collectors": collectors, "firewall_changes": 0}, indent=2))
            if status != "ok":
                return 5
        elif args.inventory_sites:
            config = load_config(args.config)
            if not config.site_inventory_enabled:
                raise ConfigError("site_inventory.enabled must be true before inventorying sites.")
            site_result: SiteInventory = inventory_sites(config.site_inventory_roots)
            print(json.dumps({"configured_virtual_hosts": site_result.total, "by_server": site_result.by_server, "hostnames": site_result.configured_hosts, "source_files": site_result.source_files, "incomplete": site_result.incomplete, "errors": site_result.errors, "note": "Configured virtual-host blocks only; not proof of DNS, TLS, or reachability."}, indent=2))
            if site_result.incomplete:
                return 4
        elif args.monitor_with_dependency_scan:
            run_forever(args.config, scan_dependencies=True)
        elif args.monitor:
            run_forever(args.config)
        else:
            print(json.dumps(run_once(args.config), indent=2))
    except (ConfigError, OSError, ValueError, RuntimeError) as exc:
        detail = str(exc) if args.diagnose or args.apply_response or args.sync_audit_worm or args.verify_audit_worm or args.rotate_audit else str(exc.__class__.__name__)
        print(f"serverroamer: {exc.__class__.__name__}: {detail}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
