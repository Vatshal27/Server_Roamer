"""Small immutable event model shared by collectors and detection rules."""
from __future__ import annotations

import ipaddress
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from typing import Any


@dataclass(frozen=True, slots=True)
class SecurityEvent:
    timestamp: str
    source: str
    kind: str
    severity: str
    message: str
    attributes: dict[str, Any]

    def __post_init__(self) -> None:
        if not isinstance(self.attributes, dict):
            raise ValueError("Event attributes must be an object")
        if self.kind != "listening_socket_observed":
            return
        protocol = self.attributes.get("protocol")
        address = self.attributes.get("local_address")
        port = self.attributes.get("port")
        state = self.attributes.get("state")
        if protocol not in {"tcp", "tcp6", "udp", "udp6"}:
            raise ValueError("Listener protocol must be TCP or UDP")
        if isinstance(port, bool) or not isinstance(port, int) or not 1 <= port <= 65535:
            raise ValueError("Listener port must be from 1 through 65535")
        if not isinstance(address, str):
            raise ValueError("Listener address must be an explicit local address")
        parsed_address = ipaddress.ip_address(address)
        if protocol.endswith("6") != isinstance(parsed_address, ipaddress.IPv6Address):
            raise ValueError("Listener protocol and address family do not match")
        expected_state = "LISTEN" if protocol.startswith("tcp") else "UNCONN"
        if state != expected_state:
            raise ValueError("Listener state does not match supported protocol state")

    @classmethod
    def create(
        cls,
        *,
        source: str,
        kind: str,
        severity: str,
        message: str,
        attributes: dict[str, Any] | None = None,
    ) -> SecurityEvent:
        return cls(
            timestamp=datetime.now(timezone.utc).isoformat(),
            source=source,
            kind=kind,
            severity=severity,
            message=message,
            attributes=attributes or {},
        )

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)
