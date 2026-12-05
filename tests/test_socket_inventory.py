import unittest
from pathlib import Path
from unittest import mock

from serverroamer.collectors import _read_proc_table, collect_listening_sockets


class SocketInventoryCollectionTests(unittest.TestCase):
    def test_collects_all_tcp_udp_v4_v6_listener_tables_and_owner_metadata(self):
        fixtures = {
            "/proc/net/tcp": "header\n0: 00000000:1F90 00000000:0000 0A 00000000:00000000 00:00000000 00000000 1000 0 12345\n",
            "/proc/net/tcp6": "header\n0: 00000000000000000000000001000000:0050 00000000000000000000000000000000:0000 0A 0:0 0:0 0 1000 0 77\n",
            "/proc/net/udp": "header\n0: 0100007F:0035 00000000:0000 07 00000000:00000000 00:00000000 00000000 1000 0 456\n",
            "/proc/net/udp6": "header\n0: 00000000000000000000000000000000:0035 00000000000000000000000000000000:0000 07 0:0 0:0 0 1000 0 99\n",
        }
        with mock.patch("serverroamer.collectors._proc_table_available", return_value=True), mock.patch("serverroamer.collectors._read_proc_table", side_effect=lambda path, **kwargs: fixtures[str(path)].splitlines()), mock.patch("serverroamer.collectors._collect_socket_owners", return_value=[("123", "sshd", "12345"), ("456", "dns", "456")]):
            events = collect_listening_sockets()
        self.assertEqual({(event.attributes["protocol"], event.attributes["port"]) for event in events}, {("tcp", 8080), ("tcp6", 80), ("udp", 53), ("udp6", 53)})
        tcp = next(event for event in events if event.attributes["protocol"] == "tcp")
        self.assertEqual(tcp.attributes["local_address"], "0.0.0.0")
        self.assertEqual(tcp.attributes["pid"], "123")
        self.assertEqual(tcp.attributes["process"], "sshd")
        self.assertEqual({(event.attributes["protocol"], event.attributes["local_address"], event.attributes["port"]) for event in events}, {("tcp", "0.0.0.0", 8080), ("tcp6", "::1", 80), ("udp", "127.0.0.1", 53), ("udp6", "::", 53)})

    def test_socket_owner_scan_skips_inaccessible_proc_process(self):
        with mock.patch("serverroamer.collectors._proc_table_available", return_value=True), mock.patch("serverroamer.collectors._collect_socket_owners", return_value=[]), mock.patch("serverroamer.collectors._read_proc_table", side_effect=lambda path, **kwargs: ["header"]):
            events = collect_listening_sockets()
        self.assertEqual(events, [])

    def test_read_proc_table_handles_nonseekable_procfs_without_tail_helper(self):
        with mock.patch("serverroamer.collectors.os.open", return_value=123), mock.patch("serverroamer.collectors.os.fdopen") as fdopen:
            handle = mock.MagicMock()
            handle.__enter__.return_value = handle
            handle.read.return_value = b"header\nrow\n"
            handle.fileno.return_value = 123
            fdopen.return_value = handle
            with mock.patch("serverroamer.collectors.os.fstat", return_value=mock.Mock(st_mode=0o100444)):
                result = _read_proc_table(Path("/proc/net/tcp"), max_bytes=1000, max_lines=10)
        self.assertEqual(result, ["header", "row"])
        handle.read.assert_called_once_with(1001)


if __name__ == "__main__":
    unittest.main()
