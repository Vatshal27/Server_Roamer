import json
import struct
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

from serverroamer import automatic_response as broker


class BrokerAuditOrderTests(unittest.TestCase):

    def test_audit_precedes_acknowledgement(self):
        order = []
        connection = Mock()
        connection.getsockopt.return_value = struct.pack(
            "3i", 123, 1000, 1000
        )
        connection.sendall.side_effect = lambda data: order.append("reply")

        result = {
            "applied": 1,
            "plan": [{"address": "8.8.8.8"}],
        }

        with patch.object(broker, "_read_line", return_value=b"{}"), \
             patch.object(broker, "apply_request_in_privileged_worker",
                          return_value=result), \
             patch.object(broker, "_config_digest", return_value="test"), \
             patch.object(broker, "_append_applied_audit",
                          side_effect=lambda *args: order.append("audit")):

            broker.handle_connection(
                connection,
                config_path=Path("test-config.json"),
                expected_uid=1000,
            )

        self.assertEqual(order, ["audit", "reply"])

    def test_audit_failure_does_not_acknowledge_success(self):
        connection = Mock()
        connection.getsockopt.return_value = struct.pack(
            "3i", 123, 1000, 1000
        )

        with patch.object(broker, "_read_line", return_value=b"{}"), \
             patch.object(broker, "apply_request_in_privileged_worker",
                          return_value={"applied": 1, "plan": [{}]}), \
             patch.object(broker, "_config_digest", return_value="test"), \
             patch.object(broker, "_append_applied_audit",
                          side_effect=OSError("test failure")):

            broker.handle_connection(
                connection,
                config_path=Path("test-config.json"),
                expected_uid=1000,
            )

        response = json.loads(connection.sendall.call_args.args[0])
        self.assertFalse(response["ok"])


if __name__ == "__main__":
    unittest.main()
