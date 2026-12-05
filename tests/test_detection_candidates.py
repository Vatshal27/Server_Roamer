from __future__ import annotations

import unittest

from serverroamer.detection import firewall_candidates
from serverroamer.models import SecurityEvent


class FirewallCandidateTests(unittest.TestCase):
    @staticmethod
    def _alert(peer_ip: str) -> SecurityEvent:
        return SecurityEvent.create(
            source="detection",
            kind="authentication_burst",
            severity="high",
            message="auth burst",
            attributes={"peer_ip": peer_ip},
        )

    def test_ipv4_mapped_ipv6_candidates_normalize_to_ipv4(self) -> None:
        self.assertEqual(firewall_candidates([self._alert("::ffff:8.8.8.8")]), ["8.8.8.8"])

    def test_ipv4_allowlist_protects_ipv4_mapped_ipv6_candidate(self) -> None:
        self.assertEqual(
            firewall_candidates([self._alert("::ffff:8.8.8.8")], allowlist=("8.8.8.0/24",)),
            [],
        )

    def test_http_burst_candidates_require_explicit_kind_selection(self) -> None:
        alert = SecurityEvent.create(source="http", kind="http_request_burst", severity="medium", message="request burst", attributes={"peer_ip": "8.8.8.8"})
        self.assertEqual(firewall_candidates([alert]), [])
        self.assertEqual(firewall_candidates([alert], kinds=("http_request_burst",)), ["8.8.8.8"])


if __name__ == "__main__":
    unittest.main()
