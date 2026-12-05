"""Explainable alert-only detection rules."""
from __future__ import annotations

import ipaddress
from collections import Counter
from datetime import datetime, timedelta, timezone

from .config import Config
from .models import SecurityEvent


def firewall_candidates(alerts: list[SecurityEvent], *, allowlist: tuple[str, ...] = (), kinds: tuple[str, ...] = ("authentication_burst",)) -> list[str]:
    """Return public source IPs for selected, explainable alerts; never enforces."""
    if not set(kinds) <= {"authentication_burst", "http_request_burst"}:
        raise ValueError("unsupported firewall candidate kind")
    protected: list[ipaddress.IPv4Network | ipaddress.IPv6Network] = []
    for allowlisted_value in allowlist:
        try:
            protected.append(ipaddress.ip_network(allowlisted_value, strict=False))
        except ValueError:
            continue
    candidates: set[str] = set()
    for alert in alerts:
        if alert.kind not in kinds or alert.severity not in {"medium", "high"}:
            continue
        if alert.kind == "authentication_burst" and alert.severity != "high":
            continue
        peer_value = alert.attributes.get("peer_ip")
        if not isinstance(peer_value, str):
            continue
        try:
            address = ipaddress.ip_address(peer_value)
        except ValueError:
            continue
        if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped is not None:
            address = address.ipv4_mapped
        if address.is_global and not any(address.version == network.version and address in network for network in protected):
            candidates.add(str(address))
    return sorted(candidates)


def _parse_timestamp(value: str) -> datetime | None:
    try:
        stamp = datetime.fromisoformat(value)
    except (TypeError, ValueError):
        return None
    return stamp.replace(tzinfo=timezone.utc) if stamp.tzinfo is None else stamp.astimezone(timezone.utc)


def apply_alert_cooldown(
    alerts: list[SecurityEvent], previous: dict[str, str], cooldown_seconds: int,
    *, now: datetime | None = None,
) -> tuple[list[SecurityEvent], dict[str, str]]:
    """Deduplicate repeated alerts by kind/source identity; never suppress findings."""
    now = now or datetime.now(timezone.utc)
    if now.tzinfo is None:
        now = now.replace(tzinfo=timezone.utc)
    else:
        now = now.astimezone(timezone.utc)
    cutoff = now - timedelta(seconds=cooldown_seconds)
    current: dict[str, str] = {}
    emitted = []
    for alert in alerts:
        peer = alert.attributes.get("peer_ip") or "unknown"
        key = f"{alert.kind}:{peer}:{alert.attributes.get('port', '')}"
        prior = _parse_timestamp(previous.get(key, ""))
        current[key] = now.isoformat()
        if prior is not None and prior >= cutoff:
            continue
        emitted.append(alert)
    for key, stamp in previous.items():
        parsed = _parse_timestamp(stamp)
        if parsed is not None and parsed >= cutoff:
            current.setdefault(key, parsed.isoformat())
    return emitted, current


def detect_auth_bursts(
    events: list[SecurityEvent], config: Config, *, history: list[dict[str, str]] | None = None,
    now: datetime | None = None,
) -> tuple[list[SecurityEvent], list[dict[str, str]]]:
    """Count unique, recent auth records; alert only when new records extend a burst."""
    now = now or datetime.now(timezone.utc)
    if now.tzinfo is None:
        now = now.replace(tzinfo=timezone.utc)
    else:
        now = now.astimezone(timezone.utc)
    cutoff = now - timedelta(seconds=config.auth_failures.window_seconds)
    prior: list[dict[str, str]] = []
    prior_fingerprints: set[str] = set()
    for item in history or []:
        if not isinstance(item, dict) or not isinstance(item.get("fingerprint"), str) or len(item["fingerprint"]) != 64:
            continue
        stamp_raw = item.get("timestamp")
        stamp = _parse_timestamp(stamp_raw) if isinstance(stamp_raw, str) else None
        if stamp is not None and cutoff <= stamp <= now + timedelta(seconds=5):
            prior.append({"fingerprint": item["fingerprint"], "peer_ip": str(item.get("peer_ip") or ""), "timestamp": stamp.isoformat()})
            prior_fingerprints.add(item["fingerprint"])
    seen = set(prior_fingerprints)
    fresh_counts: Counter[str] = Counter()
    for event in events:
        stamp = _parse_timestamp(event.timestamp) if isinstance(event.timestamp, str) else None
        fingerprint = event.attributes.get("fingerprint")
        if event.kind == "authentication_failure" and stamp is not None and cutoff <= stamp <= now + timedelta(seconds=5) and isinstance(fingerprint, str) and len(fingerprint) == 64 and fingerprint not in seen:
            seen.add(fingerprint)

            prior.append({"fingerprint": fingerprint, "peer_ip": str(event.attributes.get("peer_ip") or ""), "timestamp": stamp.isoformat()})
            fresh_counts[str(event.attributes.get("peer_ip") or "unknown")] += 1

    prior_counts = Counter(item["peer_ip"] or "unknown" for item in prior)
    alerts = []
    for peer, count in sorted(prior_counts.items()):
        if count < config.auth_failures.count or fresh_counts[peer] == 0:
            continue
        alerts.append(SecurityEvent.create(
            source="detection.auth_burst",
            kind="authentication_burst",
            severity="high",
            message="Repeated authentication failures exceeded the configured threshold.",
            attributes={"peer_ip": peer if peer != "unknown" else None, "count": count,
                        "window_seconds": config.auth_failures.window_seconds, "action": "alert_only"},
        ))
    prior.sort(key=lambda item: item["timestamp"])
    return alerts, prior[-min(config.max_events_per_cycle * 10, 100_000):]


def detect_new_listeners(current: list[SecurityEvent], previous: set[tuple[str, str, int]] | set[tuple[str, int]]) -> list[SecurityEvent]:
    alerts = []
    for event in current:
        if event.kind != "listening_socket_observed":
            continue
        try:
            port = int(event.attributes.get("port", 0))
        except (ValueError, TypeError):
            continue
        protocol = event.attributes.get("protocol")
        if protocol not in {"tcp", "tcp6", "udp", "udp6"} or not 1 <= port <= 65535:
            continue
        address = event.attributes.get("local_address")
        if not isinstance(address, str):
            continue
        key = (protocol, address, port)
        legacy_key = (protocol, port)
        if key in previous or legacy_key in previous:
            continue
        alerts.append(SecurityEvent.create(
            source="detection.new_listener", kind="new_listening_port", severity="medium",
            message="A listening TCP or bound UDP port was not present in the previous observer snapshot.",
            attributes={"protocol": key[0], "local_address": key[1], "port": key[2], "state": event.attributes.get("state"), "process": event.attributes.get("process"), "pid": event.attributes.get("pid"), "action": "alert_only"},
        ))
    return alerts


def detect_resource_pressure(events: list[SecurityEvent]) -> list[SecurityEvent]:
    """Emit explainable resource threshold signals; never take remediation actions."""
    alerts = []
    for event in events:
        if event.kind != "host_memory_observed":
            continue
        total = event.attributes.get("memory_total_kib")
        available = event.attributes.get("memory_available_kib")
        if isinstance(total, int) and isinstance(available, int) and total > 0 and 0 <= available <= total and available / total <= 0.05:
            alerts.append(SecurityEvent.create(source="detection.resources", kind="low_memory_pressure", severity="high", message="Available memory is at or below 5% of total; investigate potential resource exhaustion.", attributes={"available_percent": round(available / total * 100, 2), "action": "alert_only"}))
    return alerts


def detect_http_request_bursts(
    events: list[SecurityEvent], config: Config, *,
    history: list[dict[str, str]] | None = None, now: datetime | None = None,
) -> tuple[list[SecurityEvent], list[dict[str, str]]]:
    """Count unique, source-timestamped requests; this signal alone does not prove DoS."""
    now = now or datetime.now(timezone.utc)
    if now.tzinfo is None:
        now = now.replace(tzinfo=timezone.utc)
    else:
        now = now.astimezone(timezone.utc)
    cutoff = now - timedelta(seconds=config.request_burst.window_seconds)
    rows: list[dict[str, str]] = []
    for item in history or []:
        if not isinstance(item, dict) or not isinstance(item.get("peer_ip"), str) or not isinstance(item.get("fingerprint"), str) or len(item["fingerprint"]) != 64:
            continue
        try:
            ipaddress.ip_address(item["peer_ip"])
        except ValueError:
            continue

        stamp = _parse_timestamp(str(item.get("timestamp", "")))
        if stamp is not None and stamp <= now + timedelta(seconds=5) and stamp >= cutoff:
            rows.append({"peer_ip": item["peer_ip"], "timestamp": stamp.isoformat(), "fingerprint": str(item["fingerprint"])})
    for event in events:
        if event.kind != "http_request":
            continue
        peer = event.attributes.get("peer_ip")
        stamp = _parse_timestamp(event.timestamp) if isinstance(event.timestamp, str) else None
        fingerprint = event.attributes.get("fingerprint")
        try:
            if not isinstance(peer, (str, bytes, int, ipaddress.IPv4Address, ipaddress.IPv6Address)):
                continue
            ipaddress.ip_address(peer)
        except (TypeError, ValueError):
            continue
        if isinstance(peer, str) and stamp is not None and stamp <= now + timedelta(seconds=5) and stamp >= cutoff and isinstance(fingerprint, str) and len(fingerprint) == 64:
            rows.append({"peer_ip": peer, "timestamp": stamp.isoformat(), "fingerprint": str(fingerprint)})
    rows = list({row["fingerprint"]: row for row in rows}.values())
    counts = Counter(row["peer_ip"] for row in rows)
    alerts = [SecurityEvent.create(
        source="detection.http_rate", kind="http_request_burst", severity="medium",
        message="HTTP request volume from one observed source exceeded the configured threshold; this is a rate signal, not proof of DoS.",
        attributes={"peer_ip": peer, "count": count, "window_seconds": config.request_burst.window_seconds, "action": "alert_only"},
    ) for peer, count in sorted(counts.items()) if count >= config.request_burst.count]
    rows.sort(key=lambda row: row["timestamp"])
    return alerts, rows[-min(config.max_events_per_cycle * 10, 100_000):]


def detect_security_update_alerts(events: list[SecurityEvent]) -> list[SecurityEvent]:
    """Alert on distro-reported package security updates, not application CVEs."""
    alerts: list[SecurityEvent] = []
    for event in events:
        if event.kind != "security_update_status":
            continue
        standard = event.attributes.get("available_standard_security_updates", 0)
        esm = event.attributes.get("pending_esm_apps_updates")
        standard_pending = isinstance(standard, int) and not isinstance(standard, bool) and standard > 0
        esm_pending = isinstance(esm, int) and not isinstance(esm, bool) and esm > 0
        if esm is None:
            esm_pending = isinstance(event.attributes.get("available_security_updates"), int) and event.attributes.get("available_security_updates", 0) > 0
        if not standard_pending and not esm_pending:
            continue
        alerts.append(SecurityEvent.create(
            source="detection.security_updates",
            kind="security_updates_available",
            severity="high" if standard_pending else "medium",
            message="The distribution reports pending package security updates; review via the trusted OS package manager.",
            attributes={"distribution": event.attributes.get("distribution"), "standard_security_updates": standard, "pending_esm_apps_updates": esm, "source_timestamp": event.timestamp, "action": "alert_only", "not_a_cve_verdict": True},
        ))
    return alerts


def detect_storage_pressure(*, audit_bytes: int | None, audit_limit_bytes: int, disk_free_bytes: int | None, disk_total_bytes: int | None) -> list[SecurityEvent]:
    """Warn before local audit/disk exhaustion; never prune or remediate evidence."""
    alerts: list[SecurityEvent] = []
    if isinstance(audit_bytes, int) and not isinstance(audit_bytes, bool) and isinstance(audit_limit_bytes, int) and not isinstance(audit_limit_bytes, bool) and audit_bytes >= 0 and audit_limit_bytes > 0:
        used = audit_bytes / audit_limit_bytes * 100
        if used >= 80:
            alerts.append(SecurityEvent.create(source="detection.storage", kind="audit_capacity_warning", severity="high" if used >= 95 else "medium", message="Audit storage is nearing its configured cap; safely archive/export evidence before further writes fail.", attributes={"used_percent": round(used, 1), "audit_bytes": audit_bytes, "audit_limit_bytes": audit_limit_bytes, "action": "alert_only"}))
    if isinstance(disk_free_bytes, int) and not isinstance(disk_free_bytes, bool) and isinstance(disk_total_bytes, int) and not isinstance(disk_total_bytes, bool) and disk_total_bytes > 0 and disk_free_bytes >= 0:
        free = disk_free_bytes / disk_total_bytes * 100
        if free <= 10:
            alerts.append(SecurityEvent.create(source="detection.storage", kind="disk_space_warning", severity="high" if free <= 5 else "medium", message="Filesystem containing observer state has low free space; investigate before writes fail.", attributes={"free_percent": round(free, 1), "disk_free_bytes": disk_free_bytes, "disk_total_bytes": disk_total_bytes, "action": "alert_only"}))
    return alerts
