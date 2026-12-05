from __future__ import annotations

import io
import json
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from serverroamer.cli import main, run_forever, run_once
from serverroamer.models import SecurityEvent


class MonitorTests(unittest.TestCase):
    def test_monitor_summary_is_quiet_until_heartbeat_unless_alert_or_degraded(self) -> None:
        from serverroamer.cli import _should_emit_configuration_notice, _should_emit_monitor_summary

        healthy = {"collection_status": "ok", "source_errors": 0, "audit_status": "ok", "alerts": []}
        self.assertTrue(_should_emit_monitor_summary(healthy, last_emitted=0.0, now=1.0))
        self.assertFalse(_should_emit_monitor_summary(healthy, last_emitted=1.0, now=11.0))
        self.assertFalse(_should_emit_monitor_summary({**healthy, "alerts": [{"kind": "auth_burst"}]}, last_emitted=1.0, now=30.0))
        self.assertTrue(_should_emit_monitor_summary({**healthy, "alerts": [{"kind": "auth_burst"}]}, last_emitted=1.0, now=61.0))
        self.assertTrue(_should_emit_monitor_summary(healthy, last_emitted=1.0, now=301.0))
        self.assertFalse(_should_emit_monitor_summary({**healthy, "alerts": [{"kind": "auth_burst"}]}, last_emitted=1.0, now=11.0))
        self.assertFalse(_should_emit_monitor_summary({**healthy, "collection_status": "degraded"}, last_emitted=1.0, now=11.0))
        self.assertTrue(_should_emit_monitor_summary({**healthy, "collection_status": "degraded"}, last_emitted=1.0, now=61.0))
        self.assertTrue(_should_emit_configuration_notice("invalid", last_emitted=0.0, now=1.0))
        self.assertFalse(_should_emit_configuration_notice("invalid", last_emitted=1.0, now=11.0))
        self.assertTrue(_should_emit_configuration_notice("configuration_reloaded", last_emitted=1.0, now=2.0))

    def test_monitor_forwards_explicit_dependency_audit_mode(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            config = Path(directory) / "config.json"
            config.write_text(json.dumps({"schema_version": 1, "mode": "alert_only", "interval_seconds": 1, "state_path": str(Path(directory) / "state.json"), "audit_path": str(Path(directory) / "audit.jsonl"), "log_sources": []}), encoding="utf-8")
            captured: dict[str, object] = {}
            def one_cycle(_path: Path, *, scan_dependencies: bool = False) -> dict[str, object]:
                captured["scan_dependencies"] = scan_dependencies
                from serverroamer.cli import _request_stop
                _request_stop(0, None)
                return {"mode": "alert_only", "collection_status": "ok", "source_errors": 0, "audit_status": "ok", "alerts": []}
            with mock.patch("serverroamer.cli.run_once", side_effect=one_cycle), mock.patch("serverroamer.cli.signal.signal"):
                run_forever(config, scan_dependencies=True)
        self.assertTrue(captured["scan_dependencies"])

    def test_opt_in_monitor_scans_only_explicitly_configured_application_file(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            requirements = root / "app-requirements.txt"
            requirements.write_text("demo==1.2.3\n", encoding="utf-8")
            config = root / "config.json"
            config.write_text(json.dumps({"security_scan": {"dependency_requirements": str(requirements)}, "state_path": str(root / "state.json"), "audit_path": str(root / "audit.jsonl"), "log_sources": []}), encoding="utf-8")
            finding = SecurityEvent.create(source="application_dependency_scan", kind="application_dependency_vulnerability", severity="warning", message="finding", attributes={"package": "demo", "vulnerability_id": "TEST-1"})
            with mock.patch("serverroamer.cli.collect_application_vulnerability_inventory", return_value=[finding]) as scan, mock.patch("serverroamer.cli.collect_listening_sockets", return_value=[]), mock.patch("serverroamer.cli.collect_system_resources", return_value=[]):
                first = run_once(config, scan_dependencies=True)
                second = run_once(config, scan_dependencies=True)
            self.assertEqual(scan.call_count, 1)
            self.assertEqual(first["dependency_scan_status"], "complete")
            self.assertEqual(second["dependency_scan_status"], "complete")
            self.assertTrue(any(alert["kind"] == "application_dependency_vulnerability" for alert in first["alerts"]))

    def test_opt_in_monitor_without_explicit_requirements_reports_unavailable_once(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            config = root / "config.json"
            config.write_text(json.dumps({"state_path": str(root / "state.json"), "audit_path": str(root / "audit.jsonl"), "log_sources": []}), encoding="utf-8")
            with mock.patch("serverroamer.cli.collect_listening_sockets", return_value=[]), mock.patch("serverroamer.cli.collect_system_resources", return_value=[]):
                first = run_once(config, scan_dependencies=True)
                second = run_once(config, scan_dependencies=True)
            state = json.loads((root / "state.json").read_text(encoding="utf-8"))
            self.assertEqual(first["dependency_scan_status"], "unavailable")
            self.assertEqual(second["dependency_scan_status"], "unavailable")
            self.assertEqual(state["dependency_scan_status"], "unavailable")
            self.assertGreaterEqual(first["source_errors"], 1)

    def test_monitor_emits_cycle_lines_to_stderr(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            config = Path(directory) / "config.json"
            config.write_text(json.dumps({"schema_version": 1, "mode": "alert_only", "interval_seconds": 1, "state_path": str(Path(directory) / "state.json"), "audit_path": str(Path(directory) / "audit.jsonl"), "log_sources": []}), encoding="utf-8")
            stdout, stderr = io.StringIO(), io.StringIO()
            with mock.patch("sys.stdout", stdout), mock.patch("sys.stderr", stderr), mock.patch("serverroamer.cli._STOP_REQUESTED", False), mock.patch("serverroamer.cli.signal.signal"), mock.patch("serverroamer.cli.time.sleep", side_effect=lambda _: setattr(sys.modules["serverroamer.cli"], "_STOP_REQUESTED", True)):
                run_forever(config)
        self.assertEqual(stdout.getvalue(), "")
        self.assertIn('"mode":"alert_only"', stderr.getvalue())

    def test_monitor_audit_deduplicates_unchanged_socket_snapshots(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            config_path = root / "config.json"
            config_path.write_text(json.dumps({"state_path": str(root / "state.json"), "audit_path": str(root / "audit.jsonl"), "log_sources": [{"type": "auth_log", "path": str(root / "missing"), "enabled": False}]}), encoding="utf-8")
            socket = SecurityEvent.create(source="proc_net", kind="listening_socket_observed", severity="info", message="socket", attributes={"protocol": "tcp", "local_address": "127.0.0.1", "port": 9000, "state": "LISTEN", "socket_inode": "1", "pid": None, "process": None})
            with mock.patch("serverroamer.cli.collect_listening_sockets", return_value=[socket]):
                run_once(config_path)
                first_size = (root / "audit.jsonl").stat().st_size
                run_once(config_path)
                second_size = (root / "audit.jsonl").stat().st_size
            self.assertEqual(first_size, second_size)

    def test_diagnose_command_surfaces_unreadable_log_and_never_changes_firewall(self):
        import io

        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            config_path = root / "config.json"
            config_path.write_text(json.dumps({"state_path": str(root / "state.json"), "audit_path": str(root / "audit.jsonl"), "log_sources": [{"type": "auth_log", "path": str(root / "missing-auth"), "enabled": True}]}), encoding="utf-8")
            with mock.patch.object(sys, "argv", ["serverroamer", "--config", str(config_path), "--diagnose"]), mock.patch("serverroamer.cli.collect_listening_sockets", return_value=[]), mock.patch("serverroamer.cli.collect_system_resources", return_value=[]), mock.patch.object(sys, "stdout", new_callable=io.StringIO) as stdout:
                code = main()
        diagnostic = json.loads(stdout.getvalue())
        self.assertEqual(code, 5)
        self.assertEqual(diagnostic["firewall_changes"], 0)
        self.assertEqual(diagnostic["diagnostic_status"], "degraded")
        self.assertEqual(diagnostic["log_sources"][0]["exists"], False)

    def test_security_inventory_respects_configured_interval(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            config_path = root / "config.json"
            config_path.write_text(json.dumps({"security_scan": {"enabled": True, "interval_hours": 24}, "state_path": str(root / "state.json"), "audit_path": str(root / "audit.jsonl"), "log_sources": [{"type": "auth_log", "path": str(root / "missing"), "enabled": False}]}), encoding="utf-8")
            with mock.patch("serverroamer.cli.collect_security_update_status", return_value=[SecurityEvent.create(source="test", kind="security_update_status", severity="info", message="scan", attributes={})]) as scan, mock.patch("serverroamer.cli.collect_listening_sockets", return_value=[]):
                first = run_once(config_path)
                second = run_once(config_path)
            self.assertEqual(scan.call_count, 1)
            self.assertEqual(first["scan_status"], "complete")
            self.assertEqual(second["scan_status"], "deferred")

    def test_unavailable_socket_inventory_marks_cycle_degraded(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            config = root / "config.json"
            config.write_text(json.dumps({"state_path": str(root / "state.json"), "audit_path": str(root / "audit.jsonl"), "log_sources": [{"type": "auth_log", "path": str(root / "auth.log"), "enabled": False}]}), encoding="utf-8")
            unavailable = SecurityEvent.create(source="proc_net", kind="collector_unavailable", severity="warning", message="procfs unavailable", attributes={"source": "proc_net"})
            with mock.patch("serverroamer.cli.collect_listening_sockets", return_value=[unavailable]):
                result = run_once(config)
            self.assertEqual(result["source_errors"], 1)
            self.assertEqual(result["collection_status"], "degraded")

    def test_one_cycle_includes_current_all_transport_inventory(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            config = {
                "inventory": {"ports_enabled": True},
                "log_sources": [{"type": "auth_log", "path": str(root / "missing-auth.log"), "enabled": False}],
                "thresholds": {"new_listening_ports": {"enabled": False}},
                "state_path": str(root / "state.json"),
                "audit_path": str(root / "audit.jsonl"),
            }
            config_path = root / "config.json"
            config_path.write_text(json.dumps(config), encoding="utf-8")
            socket = SecurityEvent.create(source="proc_net", kind="listening_socket_observed", severity="info", message="socket", attributes={"protocol": "tcp", "local_address": "0.0.0.0", "port": 2222, "state": "LISTEN", "socket_inode": "12", "pid": None, "process": None})
            with mock.patch("serverroamer.cli.collect_listening_sockets", return_value=[socket]):
                result = run_once(config_path)
            saved = json.loads((root / "state.json").read_text(encoding="utf-8"))
            audit = (root / "audit.jsonl").read_text(encoding="utf-8")
        self.assertEqual(saved["listeners"], [["tcp", "0.0.0.0", 2222]])
        self.assertIn("new_listening_port", audit)
        self.assertEqual(result["firewall_changes"], 0)

    def test_one_shot_uses_explicit_user_writable_state_paths(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            config_path = root / "config.json"
            config_path.write_text(json.dumps({"state_path": str(root / "state.json"), "audit_path": str(root / "audit.jsonl")}), encoding="utf-8")
            with mock.patch.object(sys, "argv", ["serverroamer", "--config", str(config_path), "--once"]), mock.patch("serverroamer.cli.collect_auth_failures", return_value=[]), mock.patch("serverroamer.cli.collect_access_requests", return_value=[]), mock.patch("serverroamer.cli.collect_listening_sockets", return_value=[]), mock.patch("serverroamer.cli.collect_system_resources", return_value=[]), mock.patch("serverroamer.cli.collect_host_identity", return_value=[]):
                self.assertEqual(main(), 0)
            self.assertTrue((root / "state.json").exists())

    def test_example_configuration_runs_one_shot_as_unprivileged_user(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            config_path = root / "config.json"
            example = json.loads((Path(__file__).parents[1] / "config.example.json").read_text(encoding="utf-8"))
            example["state_path"] = str(root / "state.json")
            example["audit_path"] = str(root / "audit.jsonl")
            example["log_sources"] = [{"type": "auth_log", "path": str(root / "missing.log"), "enabled": False}]
            config_path.write_text(json.dumps(example), encoding="utf-8")
            with mock.patch.object(sys, "argv", ["serverroamer", "--config", str(config_path), "--once"]), mock.patch("serverroamer.cli.collect_auth_failures", return_value=[]), mock.patch("serverroamer.cli.collect_access_requests", return_value=[]), mock.patch("serverroamer.cli.collect_listening_sockets", return_value=[]), mock.patch("serverroamer.cli.collect_system_resources", return_value=[]), mock.patch("serverroamer.cli.collect_host_identity", return_value=[]):
                self.assertEqual(main(), 0)
            self.assertTrue((root / "state.json").exists())


if __name__ == "__main__":
    unittest.main()
