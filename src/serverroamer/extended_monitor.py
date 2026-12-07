"""Opt-in, bounded, alert-only checks. No execution or firewall privileges."""
from __future__ import annotations

import os
import re
import hashlib
from datetime import datetime, timezone, timedelta
from pathlib import Path
from typing import Any

from .collectors import _read_proc_table
from .file_integrity import fingerprint_with_mode
from .models import SecurityEvent
from .web_detection import detect_web_indicators


def _alert(kind: str, message: str, **attributes: Any) -> SecurityEvent:
    return SecurityEvent.create(source='detection.extended', kind=kind,
        severity='medium', message=message, attributes={'action':'alert_only', **attributes})


def inspect_files(policies: tuple[tuple[str, str, int], ...]) -> list[SecurityEvent]:
    alerts = []
    for path, expected_hash, expected_mode in policies:
        try:
            actual, mode = fingerprint_with_mode(path)
            if actual != expected_hash:
                alerts.append(_alert('file_integrity_changed', 'File differs from explicitly configured digest.', path=path))
            if mode != expected_mode:
                alerts.append(_alert('file_permissions_changed', 'File permissions differ from configured mode.', path=path))
        except (OSError, ValueError) as exc:
            alerts.append(_alert('extended_collection_unavailable', 'Configured file could not be checked.', path=path, error_type=type(exc).__name__))
    return alerts


def inspect_processes(names: tuple[str, ...]) -> tuple[list[SecurityEvent], dict[str, Any]]:
    matches = set()
    inspected = 0
    inaccessible = 0
    truncated = False
    try:
        with os.scandir('/proc') as entries:
            for entry in entries:
                if not entry.name.isdecimal():
                    continue
                if inspected >= 4096:
                    truncated = True
                    break
                inspected += 1
                try:
                    with open(Path(entry.path) / 'comm', 'rb') as f:
                        name = f.read(128).decode('utf-8', errors='replace').strip()
                except FileNotFoundError:
                    continue
                except OSError:
                    inaccessible += 1
                    continue
                if name in names:
                    matches.add(name)
    except OSError:
        inaccessible += 1
    alerts = [_alert('watched_process_observed', 'Configured process name observed; not proof of malicious execution.', process_name=n) for n in sorted(matches)]
    if inaccessible or truncated:
        alerts.append(_alert('extended_collection_unavailable', 'Process inventory is partial.', collector='processes'))
    return alerts, {'inspected':inspected, 'inaccessible':inaccessible, 'truncated':truncated, 'coverage_verified':False}


def inspect_network(limit: int) -> tuple[list[SecurityEvent], dict[str, Any]]:
    count = 0
    try:
        for family in ('tcp','tcp6'):
            path = Path('/proc/net') / family
            lines = _read_proc_table(path, max_bytes=2_000_000, max_lines=10001)
            if not lines or 'local_address' not in lines[0]:
                raise ValueError('unexpected table')
            for line in lines[1:]:
                fields = line.split()
                if len(fields) < 4 or not re.fullmatch(r'[0-9A-Fa-f]{2}', fields[3]):
                    raise ValueError('unexpected row')
                count += fields[3] == '01'
    except (OSError, ValueError) as exc:
        return [_alert('extended_collection_unavailable', 'TCP inventory unavailable or exceeded bounds.', collector='tcp', error_type=type(exc).__name__)], {'status':'unavailable','coverage_verified':False}
    alerts = []
    if count >= limit:
        alerts.append(_alert('tcp_connection_threshold', 'Visible established TCP connections meet configured threshold.', count=count, threshold=limit))
    return alerts, {'status':'ok','established_tcp':count,'coverage_verified':False}


def evaluate_extended(config: Any, access: list[SecurityEvent]) -> tuple[list[SecurityEvent], dict[str, Any]]:
    policy = config.extended_monitor
    status: dict[str, Any] = {'status':'disabled','execution_authorized':False}
    if not (policy.web_indicators or policy.files or policy.process_names or policy.tcp_connection_limit):
        return [], status
    status['status'] = 'alert_only'
    alerts: list[SecurityEvent] = []
    if policy.web_indicators:
        alerts.extend(detect_web_indicators(access))
        status['web'] = {'enabled_sources':sum(s.enabled for s in config.access_logs), 'request_records':sum(e.kind == 'http_request' for e in access), 'coverage_verified':False}
        if any(e.kind == 'collector_unavailable' for e in access):
            alerts.append(_alert('extended_collection_unavailable', 'HTTP source unavailable.', collector='web'))
        if not status['web']['enabled_sources']:
            alerts.append(_alert('extended_collection_unavailable', 'No HTTP access source enabled.', collector='web'))
    if policy.files:
        alerts.extend(inspect_files(policy.files))
        status['files'] = {'configured':len(policy.files)}
    snapshot = None
    if policy.host_snapshot and (policy.process_names or policy.tcp_connection_limit):
        from .host_inventory import read_snapshot
        try:
            snapshot = read_snapshot(policy)
            status['host_snapshot'] = 'available'
        except (OSError, ValueError, TypeError, KeyError, OverflowError, RecursionError):
            status['host_snapshot'] = 'unavailable'
            alerts.append(_alert('extended_collection_unavailable', 'Host inventory snapshot unavailable; using restricted local view.', collector='host_snapshot'))
    if policy.process_names:
        if snapshot is None:
            found, status['processes'] = inspect_processes(policy.process_names)
            alerts.extend(found)
        else:
            status['processes'] = snapshot['processes']
            alerts.extend(_alert('watched_process_observed', 'Configured process name observed; not proof of malicious execution.', process_name=n) for n in snapshot['matches'])
            if snapshot['processes']['inaccessible'] or snapshot['processes']['truncated']:
                alerts.append(_alert('extended_collection_unavailable', 'Process inventory is partial.', collector='processes'))
    if policy.tcp_connection_limit:
        if snapshot is None:
            found, status['network'] = inspect_network(policy.tcp_connection_limit)
            alerts.extend(found)
        else:
            status['network'] = snapshot['network']
            if status['network']['status'] != 'ok':
                alerts.append(_alert('extended_collection_unavailable', 'Host TCP inventory unavailable.', collector='tcp'))
            elif status['network']['established_tcp'] >= policy.tcp_connection_limit:
                alerts.append(_alert('tcp_connection_threshold', 'Visible established TCP connections meet configured threshold.', count=status['network']['established_tcp'], threshold=policy.tcp_connection_limit))
    status['findings'] = len(alerts)
    status['partial_coverage'] = True
    if any(a.kind == 'extended_collection_unavailable' for a in alerts) or status.get('processes',{}).get('inaccessible') or status.get('processes',{}).get('truncated'):
        status['status'] = 'degraded'
    return alerts, status


def extended_cooldown(alerts: list[SecurityEvent], previous: Any, seconds: int) -> tuple[list[SecurityEvent], dict[str, str]]:
    """Per-finding identity; persistent findings re-alert after the interval."""
    now = datetime.now(timezone.utc)
    previous = previous if isinstance(previous, dict) else {}
    state = {}
    emitted = []
    for alert in alerts:
        identity = (alert.kind, alert.attributes.get('path'), alert.attributes.get('process_name'), alert.attributes.get('collector'))
        key = hashlib.sha256(repr(identity).encode()).hexdigest()
        prior = None
        try:
            prior = datetime.fromisoformat(previous.get(key, ''))
            if prior.tzinfo is None or prior > now:
                prior = None
        except (TypeError, ValueError):
            pass
        if prior is not None and now - prior < timedelta(seconds=seconds):
            state[key] = prior.isoformat()
            continue
        if key not in state:
            emitted.append(alert)
            state[key] = now.isoformat()
    return emitted, state
