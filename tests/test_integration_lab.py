import json
import os
import socket
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from serverroamer import automatic_response as broker


class BrokerIntegrationTests(unittest.TestCase):

    def test_consecutive_socket_requests(self):
        with tempfile.TemporaryDirectory() as directory:
            config = Path(directory) / "config.json"
            config.write_text("{}")

            with patch.object(
                broker,
                "apply_request_in_privileged_worker",
                return_value={"applied": 0, "plan": []},
            ) as worker:

                for _ in range(3):
                    client, server = socket.socketpair()

                    with client, server:
                        client.settimeout(2)
                        client.sendall(b"{}\n")

                        broker.handle_connection(
                            server,
                            config_path=config,
                            expected_uid=os.getuid(),
                        )

                        response = json.loads(
                            client.makefile("rb").readline()
                        )

                        self.assertTrue(response["ok"])
                        self.assertEqual(response["applied"], 0)

                self.assertEqual(worker.call_count, 3)

    def test_unauthorized_socket_peer(self):
        client, server = socket.socketpair()

        with client, server:
            client.settimeout(2)
            client.sendall(b"{}\n")

            with patch.object(
                broker,
                "apply_request_in_privileged_worker",
            ) as worker:

                broker.handle_connection(
                    server,
                    config_path=Path("unused.json"),
                    expected_uid=os.getuid() + 1,
                )

                response = json.loads(
                    client.makefile("rb").readline()
                )

                self.assertFalse(response["ok"])
                worker.assert_not_called()


if __name__ == "__main__":
    unittest.main()
