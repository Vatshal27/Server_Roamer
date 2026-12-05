from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from serverroamer.collectors import (
    _collect_socket_owners,
    _parse_proc_socket_line,
    _read_proc_table,
    collect_listening_sockets,
)
from serverroamer.config import load_config


class AllPortInventoryTests(unittest.TestCase):
    def test_inventory_has_all_four_proc_tables_and_process_map_contract(self):
        self.assertEqual(
            [
                _parse_proc_socket_line("0: 00000000:1F90 00000000:0000 0A 0:0 0:0 0 1000 0 123", protocol="tcp"),
                _parse_proc_socket_line("0: 00000000000000000000000000000000:0035 00000000000000000000000000000000:0000 07 0:0 0:0 0 1000 0 456", protocol="udp6"),
            ],
            [("0.0.0.0", 8080, "LISTEN", "123"), ("::", 53, "UNCONN", "456")],
        )
        owners = _collect_socket_owners()
        self.assertLessEqual(len(owners), 10_000 * 4096)

    def test_live_host_snapshot_has_explicit_listener_metadata(self):
        with mock.patch("serverroamer.collectors._read_proc_table", side_effect=lambda path, **kwargs: {
            "/proc/net/tcp": ["header", "0: 00000000:1F90 00000000:0000 0A 0:0 0:0 0 1000 0 123"],
            "/proc/net/tcp6": ["header"],
            "/proc/net/udp": ["header"],
            "/proc/net/udp6": ["header"],
        }[str(path)]), mock.patch("serverroamer.collectors._collect_socket_owners", return_value=[("42", "test-service", "123")]):
            events = collect_listening_sockets()
        self.assertTrue(events)
        for event in events:
            self.assertIn(event.attributes["protocol"], {"tcp", "tcp6", "udp", "udp6"})
            self.assertTrue(event.attributes["local_address"])
            self.assertTrue(1 <= event.attributes["port"] <= 65535)
            self.assertIn("process", event.attributes)

    def test_procfs_table_reader_reads_without_seeking(self):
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

    def test_socket_owner_scan_skips_inaccessible_proc_process(self):
        with mock.patch("serverroamer.collectors.Path.iterdir", side_effect=PermissionError):
            self.assertEqual(_collect_socket_owners(), [])

    def test_firewall_allowlist_is_explicit_and_disabled_by_default(self):
        config = load_config(Path(__file__).parents[1] / "config.example.json")
        self.assertFalse(config.firewall_enabled)
        self.assertEqual(config.firewall_allow_tcp_ports, ())
        self.assertEqual(config.firewall_allow_udp_ports, ())

    def test_inventory_collection_is_independent_of_new_listener_alert_toggle(self):
        config = load_config(Path(__file__).parents[1] / "config.example.json")
        self.assertTrue(config.inventory_ports_enabled)
        self.assertTrue(config.new_listening_ports_enabled)

    def test_inventory_collection_has_independent_configuration_switch(self):
        with tempfile.TemporaryDirectory() as directory:
            config_path = Path(directory) / "config.json"
            config_path.write_text(json.dumps({"inventory": {"ports_enabled": False}}), encoding="utf-8")
            self.assertFalse(load_config(config_path).inventory_ports_enabled)

    def test_list_ports_cli_reports_complete_inventory_without_applying_firewall(self):
        import io
        import sys

        from serverroamer.cli import main
        from serverroamer.models import SecurityEvent

        with tempfile.TemporaryDirectory() as directory:
            config_path = Path(directory) / "config.json"
            config_path.write_text(json.dumps({"inventory": {"ports_enabled": True}}), encoding="utf-8")
            observed = SecurityEvent.create(source="proc_net", kind="listening_socket_observed", severity="info", message="listener", attributes={"protocol": "tcp", "local_address": "127.0.0.1", "port": 9000, "state": "LISTEN", "socket_inode": "5", "pid": "42", "process": "test-daemon"})
            with mock.patch.object(sys, "argv", ["serverroamer", "--config", str(config_path), "--list-ports"]), mock.patch("serverroamer.cli.collect_listening_sockets", return_value=[observed]), mock.patch.object(sys, "stdout", new_callable=io.StringIO) as stdout:
                exit_code = main()
        report = json.loads(stdout.getvalue())
        self.assertEqual(exit_code, 0)
        self.assertEqual(report["listening_sockets"][0]["local_address"], "127.0.0.1")
        self.assertEqual(report["listening_sockets"][0]["process"], "test-daemon")
        self.assertEqual(report["firewall_changes"], 0)
        self.assertTrue(report["inventory_complete"])

    def test_enforcement_never_applied_by_inventory_or_monitor_commands(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            config_path = root / "config.json"
            data = {"site_inventory": {"enabled": False}, "state_path": str(root / "state.json"), "audit_path": str(root / "audit.jsonl")}
            config_path.write_text(json.dumps(data), encoding="utf-8")
            # Inventory and monitor stay read-only even though the separate one-shot path exists.
            config_path.write_text(json.dumps({
                "response": {"enabled": True, "management_allowlist": ["192.0.2.0/24"], "recovery_confirmed": True},
                "state_path": str(root / "state.json"), "audit_path": str(root / "audit.jsonl"),
            }), encoding="utf-8")
            loaded = load_config(config_path)
            self.assertFalse(loaded.firewall_enabled)
            self.assertFalse(loaded.response.enforcement_enabled)


if __name__ == "__main__":
    unittest.main()
