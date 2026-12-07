"""Bounded, alert-only indicators; no payload storage or exploitation checks."""
from __future__ import annotations

import re
from collections.abc import Iterable
from urllib.parse import unquote, unquote_plus

from .models import SecurityEvent

RULES = {
    'xss': re.compile(r'<\s*script\b', re.I),
    'sql_injection': re.compile(r'\bunion\s+(?:all\s+)?select\b', re.I),
    'directory_traversal': re.compile(r'(?:^|[/\\])\.\.(?:[/\\]|$)'),
    'command_injection': re.compile(r'(?:[;|&]\s*(?:sh|bash|cmd|powershell)\b|\$\()', re.I),
}


def classify_target(target: str) -> list[str]:
    """Inspect a bounded request target; retain only indicator names.

    These are heuristic examples, not complete vulnerability detection.
    Do not use these labels for automatic blocking.
    """
    path, _, query = target[:4096].partition('?')
    decoded = unquote(path) + '\n' + unquote_plus(query)
    return [name for name, pattern in RULES.items() if pattern.search(decoded)]


def detect_web_indicators(events: Iterable[SecurityEvent]) -> list[SecurityEvent]:
    alerts = []
    seen: set[str] = set()
    for event in events:
        if event.kind != 'http_request':
            continue
        path = event.attributes.get('path')
        names = classify_target(path) if isinstance(path, str) else []
        # The collector may supply bounded labels from the query, without
        # persisting the query itself. This is advisory evidence only.
        labels = event.attributes.get('web_indicators', [])
        if isinstance(labels, list):
            names.extend(name for name in RULES if name in labels)
        for name in names:
            if name in seen:
                continue
            seen.add(name)
            alerts.append(SecurityEvent.create(
                source='detection.web', kind='web_indicator_' + name,
                severity='medium',
                message='Suspicious HTTP request-target indicator; not proof of exploitation.',
                attributes={'peer_ip': event.attributes.get('peer_ip'),
                            'action': 'alert_only', 'indicator': name},
            ))
    return alerts
