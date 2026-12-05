"""Validated policy model for explicitly allowlisted inbound firewall access."""
from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True, slots=True)
class InboundFirewallPolicy:
    enabled: bool
    allow_tcp_ports: tuple[int, ...]
    allow_udp_ports: tuple[int, ...]

    def __post_init__(self) -> None:
        if not isinstance(self.enabled, bool):
            raise ValueError("enabled must be boolean")
        for label, ports in (("allow_tcp_ports", self.allow_tcp_ports), ("allow_udp_ports", self.allow_udp_ports)):
            if not isinstance(ports, tuple) or len(ports) > 128:
                raise ValueError(f"{label} must be a tuple with at most 128 entries")
            if any(isinstance(port, bool) or not isinstance(port, int) or not 1 <= port <= 65535 for port in ports):
                raise ValueError(f"{label} entries must be integer ports from 1 to 65535")
            if len(ports) != len(set(ports)):
                raise ValueError(f"{label} ports must be unique")
        if self.enabled and not (self.allow_tcp_ports or self.allow_udp_ports):
            raise ValueError("enabled inbound firewall requires an explicit non-empty port allowlist")
