from __future__ import annotations

import unittest

from serverroamer.models import SecurityEvent


class ListenerEventValidationTests(unittest.TestCase):
    def test_legacy_incomplete_listener_event_is_rejected(self):
        with self.assertRaises(ValueError):
            SecurityEvent.create(source="proc_net", kind="listening_socket_observed", severity="info", message="listener", attributes={"protocol": "tcp", "port": 8080})

    def test_listener_event_rejects_non_address_and_family_mismatch(self):
        for attributes in (
            {"protocol": "tcp", "local_address": "external", "port": 22, "state": "LISTEN"},
            {"protocol": "tcp", "local_address": "::", "port": 22, "state": "LISTEN"},
            {"protocol": "udp", "local_address": "0.0.0.0", "port": 0, "state": "UNCONN"},
            {"protocol": "udp", "local_address": "0.0.0.0", "port": 53, "state": "LISTEN"},
        ):
            with self.subTest(attributes=attributes), self.assertRaises(ValueError):
                SecurityEvent.create(source="test", kind="listening_socket_observed", severity="info", message="invalid", attributes=attributes)

    def test_valid_explicit_tcp_listener_event_round_trips(self):
        event = SecurityEvent.create(source="proc_net", kind="listening_socket_observed", severity="info", message="listener", attributes={"protocol": "tcp", "local_address": "0.0.0.0", "port": 443, "state": "LISTEN", "socket_inode": "123", "pid": None, "process": None})
        self.assertEqual(event.to_dict()["attributes"]["port"], 443)

    def test_security_event_rejects_non_dictionary_attributes(self):
        with self.assertRaises(ValueError):
            SecurityEvent(timestamp="now", source="test", kind="listening_socket_observed", severity="info", message="invalid", attributes=None)  # type: ignore[arg-type]


if __name__ == "__main__":
    unittest.main()
