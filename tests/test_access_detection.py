from __future__ import annotations

import json
import os
import signal
import subprocess
import sys
import tempfile
import time
import unittest
from datetime import UTC, datetime, timedelta, timezone
from pathlib import Path
from unittest import mock

from serverroamer.cli import run_forever, run_once
from serverroamer.collectors import (
    collect_access_requests,
    collect_auth_failures,
    collect_journald_auth_failures,
    collect_listening_sockets,
    collect_system_resources,
)
from serverroamer.config import AccessLogConfig, ConfigError, load_config
from serverroamer.detection import apply_alert_cooldown, detect_http_request_bursts
from serverroamer.models import SecurityEvent
from serverroamer.store import Store


class AccessCollectorTests(unittest.TestCase):
    def test_synthetic_auth_attack_candidates_are_scoped_and_auth_burst_required(self) -> None:
        from serverroamer.response import NftablesResponsePolicy, build_temporary_block_plan

        peer = "8.8.8.8"
        failures = [
            SecurityEvent.create(
                source="auth_log", kind="authentication_failure", severity="info",
                message="synthetic failure", attributes={"peer_ip": peer, "fingerprint": f"{n:064x}"},
            )
            for n in range(3)
        ]
        burst = SecurityEvent.create(
            source="detection.auth_burst", kind="authentication_burst", severity="high",
            message="synthetic burst", attributes={"peer_ip": peer, "count": 10},
        )
        policy = NftablesResponsePolicy(
            enabled=True, dry_run=True, minimum_auth_failures=10,
            management_allowlist=("192.0.2.0/24",), recovery_confirmed=True,
        )
        plan = build_temporary_block_plan([*failures, burst], policy)
        self.assertEqual([item.address for item in plan], [peer])
        self.assertEqual(build_temporary_block_plan(failures, policy), ())
        management_policy = NftablesResponsePolicy(
            enabled=True, dry_run=True, minimum_auth_failures=10,
            management_allowlist=("8.8.8.8/32",), recovery_confirmed=True,
        )
        self.assertEqual(build_temporary_block_plan([*failures, burst], management_policy), ())

    def test_security_scan_outage_does_not_block_cheap_monitor_cycles(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            config = root / "config.json"
            config.write_text(json.dumps({"state_path": str(root / "state.json"), "audit_path": str(root / "audit.jsonl"), "security_scan": {"enabled": True}, "log_sources": [{"type": "auth_log", "path": str(root / "missing.log"), "enabled": False}]}), encoding="utf-8")
            unavailable = SecurityEvent.create(source="os_security_updates", kind="collector_unavailable", severity="warning", message="apt index locked", attributes={"source": "os_security_updates"})
            with mock.patch("serverroamer.cli.collect_security_update_status", return_value=[unavailable]), mock.patch("serverroamer.cli.collect_listening_sockets", return_value=[]):
                first = run_once(config)
                second = run_once(config)
        self.assertEqual(first["scan_status"], "unavailable")
        self.assertEqual(first["collection_status"], "degraded")
        self.assertEqual(second["scan_status"], "unavailable")

    def test_system_resource_collector_emits_explicit_gauges(self) -> None:
        events = collect_system_resources()
        self.assertTrue(any(event.kind == "host_load_observed" for event in events))
        self.assertTrue(any(event.kind == "host_memory_observed" for event in events))

    def test_system_resource_collector_reports_missing_sources(self) -> None:
        with mock.patch("serverroamer.collectors.os.open", side_effect=PermissionError):
            events = collect_system_resources()
        self.assertEqual([event.attributes["source"] for event in events], ["proc_loadavg", "proc_meminfo"])

    def test_proc_network_namespace_unavailable_is_reported(self):
        with mock.patch("serverroamer.collectors._proc_table_available", return_value=False):
            events = collect_listening_sockets()
        self.assertEqual(len(events), 1)
        self.assertEqual(events[0].kind, "collector_unavailable")
        self.assertEqual(events[0].attributes["reason"], "procfs_unavailable")

    def test_journald_collector_parses_only_auth_metadata_and_caps_events(self) -> None:
        now_us = str(int(datetime.now(UTC).timestamp() * 1_000_000))
        records = [
            {"MESSAGE": "Failed password for invalid user sample from 203.0.113.7 port 22 ssh2", "__REALTIME_TIMESTAMP": now_us},
            {"MESSAGE": "Accepted password for sample from 203.0.113.7 port 22 ssh2", "__REALTIME_TIMESTAMP": now_us},
            {"MESSAGE": "authentication failure rhost=2001:db8::7 user=person", "__REALTIME_TIMESTAMP": now_us},
        ]
        output = b"\n".join(json.dumps(item).encode() for item in records)
        with mock.patch("serverroamer.collectors.subprocess.run", return_value=mock.Mock(returncode=0, stdout=output)) as run:
            events, available = collect_journald_auth_failures(max_events=1)
        self.assertTrue(available)
        self.assertEqual(len(events), 1)
        self.assertEqual(events[0].attributes["peer_ip"], "203.0.113.7")
        self.assertEqual(len(events[0].attributes["fingerprint"]), 64)
        self.assertNotIn("person", json.dumps(events[0].to_dict()))
        self.assertEqual(run.call_args.args[0][0], "/usr/bin/journalctl")
        self.assertEqual(run.call_args.kwargs["timeout"], 3)
        self.assertIn("--grep", run.call_args.args[0])
        self.assertIs(run.call_args.kwargs["stdin"], subprocess.DEVNULL)
        self.assertTrue(run.call_args.kwargs["close_fds"])

    def test_journald_collector_reports_unavailable_without_failing_cycle(self) -> None:
        with mock.patch("serverroamer.collectors.subprocess.run", side_effect=FileNotFoundError):
            events, available = collect_journald_auth_failures(max_events=5)
        self.assertFalse(available)
        self.assertEqual(events, [])

    def test_journald_collector_refuses_oversized_command_output(self) -> None:
        with mock.patch("serverroamer.collectors.subprocess.run", return_value=mock.Mock(returncode=0, stdout=b"x" * (4 * 1024 * 1024 + 1))):
            events, available = collect_journald_auth_failures(max_events=10)
        self.assertEqual(events, [])
        self.assertFalse(available)

    def test_journal_unavailable_marks_whole_cycle_degraded(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            auth = root / "auth.log"
            auth.write_text("", encoding="utf-8")
            config_path = root / "config.json"
            config_path.write_text(json.dumps({"schema_version": 1, "mode": "alert_only", "interval_seconds": 1, "max_events_per_cycle": 10, "max_audit_bytes": 100000, "log_sources": [{"type": "auth_log", "path": str(auth), "enabled": True}], "collectors": {"journald_auth": {"enabled": True}}, "thresholds": {"auth_failures": {"count": 2, "window_seconds": 60}, "requests_per_ip": {"count": 10, "window_seconds": 60}, "new_listening_ports": {"enabled": False}}, "state_path": str(root / "state.json"), "audit_path": str(root / "audit.jsonl")}), encoding="utf-8")
            with mock.patch("serverroamer.collectors.subprocess.run", side_effect=FileNotFoundError):
                result = run_once(config_path)
        self.assertEqual(result["collection_status"], "degraded")
        self.assertEqual(result["source_errors"], 1)

    def test_fifo_log_path_is_rejected_without_blocking(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "access.log"
            os.mkfifo(path)
            started = datetime.now(UTC)
            events = collect_access_requests([AccessLogConfig("nginx_access", path)], max_events=1)
            elapsed = (datetime.now(UTC) - started).total_seconds()
        self.assertEqual(len(events), 1)
        self.assertEqual(events[0].kind, "collector_unavailable")
        self.assertLess(elapsed, 1)

    def test_extremely_long_syslog_line_is_fingerprinted_stably_without_raw_retention(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "auth.log"
            stamp = datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%S+00:00")
            path.write_text(stamp + " host sshd: Failed password from 203.0.113.4 " + "x" * 10000 + "\n", encoding="utf-8")
            config_path = Path(directory) / "config.json"
            config_path.write_text(json.dumps({"log_sources": [{"type": "auth_log", "path": str(path), "enabled": True}]}), encoding="utf-8")
            event = collect_auth_failures(load_config(config_path))[0]
        self.assertEqual(len(event.attributes["fingerprint"]), 64)
        self.assertNotIn("x" * 100, json.dumps(event.to_dict()))

    def test_nginx_timestamp_is_used_instead_of_scan_time(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "access.log"
            stamp = (datetime.now(UTC) - timedelta(minutes=10)).strftime("%d/%b/%Y:%H:%M:%S %z")
            path.write_text(f'203.0.113.7 - - [{stamp}] "GET / HTTP/1.1" 200 12\n', encoding="utf-8")
            events = collect_access_requests([AccessLogConfig("nginx_access", path)], max_events=10)
        observed = datetime.fromisoformat(events[0].timestamp)
        self.assertLess((datetime.now(UTC) - observed).total_seconds(), 11 * 60)
        self.assertGreater((datetime.now(UTC) - observed).total_seconds(), 9 * 60)

    def test_caddy_source_timestamp_is_used_for_request_window(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "access.jsonl"
            stamp = (datetime.now(UTC) - timedelta(minutes=10)).timestamp()
            path.write_text(json.dumps({"ts": stamp, "request": {"remote_ip": "203.0.113.3", "method": "GET", "uri": "/old"}, "status": 200}) + "\n", encoding="utf-8")
            events = collect_access_requests([AccessLogConfig("caddy_json_access", path)], max_events=10)
        observed = datetime.fromisoformat(events[0].timestamp)
        self.assertGreater((datetime.now(UTC) - observed).total_seconds(), 9 * 60)

    def test_auth_failure_keeps_syslog_source_timestamp(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            log = root / "auth.log"
            now = datetime.now(UTC)
            log.write_text(f"{now.strftime('%b')} {now.day:2d} {now.strftime('%H:%M:%S')} host sshd[1]: Failed password for invalid user root from 203.0.113.7 port 22 ssh2\n", encoding="utf-8")
            config_path = root / "config.json"
            config_path.write_text(json.dumps({"log_sources": [{"type": "auth_log", "path": str(log), "enabled": True}], "thresholds": {"auth_failures": {"count": 1}}}), encoding="utf-8")
            events = collect_auth_failures(load_config(config_path))
        observed = datetime.fromisoformat(events[0].timestamp)
        self.assertEqual((observed.month, observed.day), (now.month, now.day))

    def test_auth_failure_parses_iso_timestamp_and_timezone(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            log = root / "auth.log"
            source_stamp = (datetime.now(UTC) - timedelta(seconds=10)).astimezone(timezone(timedelta(hours=2))).strftime("%Y-%m-%dT%H:%M:%S+02:00")
            log.write_text(f"{source_stamp} host sshd[1]: Failed password for invalid user root from 203.0.113.7 port 22 ssh2\n", encoding="utf-8")
            config_path = root / "config.json"
            config_path.write_text(json.dumps({"log_sources": [{"type": "auth_log", "path": str(log), "enabled": True}]}), encoding="utf-8")
            event = collect_auth_failures(load_config(config_path))[0]
        self.assertEqual(datetime.fromisoformat(event.timestamp).utcoffset(), timedelta(0))

    def test_historic_auth_failures_are_not_treated_as_current_burst(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            log = root / "auth.log"
            log.write_text("2024-01-02T03:04:05+02:00 host sshd[1]: Failed password for invalid user root from 203.0.113.7 port 22 ssh2\n", encoding="utf-8")
            config = root / "config.json"
            config.write_text(json.dumps({"log_sources": [{"type": "auth_log", "path": str(log), "enabled": True}], "thresholds": {"auth_failures": {"count": 1, "window_seconds": 60}}}), encoding="utf-8")
            self.assertEqual(collect_auth_failures(load_config(config)), [])

    def test_future_auth_timestamps_beyond_clock_skew_are_ignored(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            log = root / "auth.log"
            future = (datetime.now(UTC) + timedelta(days=2)).strftime("%Y-%m-%dT%H:%M:%S+00:00")
            log.write_text(f"{future} host sshd[1]: Failed password for invalid user root from 203.0.113.7 port 22 ssh2\n", encoding="utf-8")
            config = root / "config.json"
            config.write_text(json.dumps({"log_sources": [{"type": "auth_log", "path": str(log), "enabled": True}]}), encoding="utf-8")
            self.assertEqual(collect_auth_failures(load_config(config)), [])

    def test_malformed_caddy_fields_are_ignored_not_crash(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "access.jsonl"
            path.write_text(json.dumps({"ts": datetime.now(UTC).timestamp(), "request": {"remote_ip": "203.0.113.2", "method": [], "uri": "/"}, "status": True}) + "\n", encoding="utf-8")
            events = collect_access_requests([AccessLogConfig("caddy_json_access", path)], max_events=10)
        self.assertEqual(events, [])

    def test_ipv6_mapped_ipv4_caddy_peer_normalizes_for_same_source(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "access.jsonl"
            stamp = datetime.now(UTC).timestamp()
            rows = [
                {"ts": stamp, "request": {"remote_ip": "::ffff:203.0.113.12", "method": "GET", "uri": "/mapped"}, "status": 200},
                {"ts": stamp, "request": {"remote_ip": "[2001:db8::9]:443", "method": "GET", "uri": "/v6"}, "status": 200},
            ]
            path.write_text("\n".join(json.dumps(row) for row in rows) + "\n", encoding="utf-8")
            events = collect_access_requests([AccessLogConfig("caddy_json_access", path)], max_events=10)
        self.assertEqual([event.attributes["peer_ip"] for event in events], ["203.0.113.12", "2001:db8::9"])

    def test_nginx_combined_log_validates_ip_and_drops_query_string(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "access.log"
            stamp = datetime.now(UTC).strftime("%d/%b/%Y:%H:%M:%S %z")
            path.write_text(
                f'203.0.113.7 - - [{stamp}] "GET /login?password=do-not-store HTTP/1.1" 401 123\n'
                f'not-an-ip - - [{stamp}] "GET / HTTP/1.1" 200 1\n',
                encoding="utf-8",
            )
            events = collect_access_requests([AccessLogConfig("nginx_access", path)], max_events=10)
        self.assertEqual(len(events), 1)
        self.assertEqual(events[0].attributes["peer_ip"], "203.0.113.7")
        self.assertEqual(len(events[0].attributes["fingerprint"]), 64)
        self.assertEqual(events[0].attributes["path"], "/login")
        self.assertNotIn("password", json.dumps(events[0].to_dict()))

    def test_caddy_json_log_extracts_metadata_only(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "access.jsonl"
            path.write_text(json.dumps({"ts": datetime.now(UTC).timestamp(), "request": {"remote_ip": "2001:db8::2", "method": "GET", "uri": "/item?q=secret"}, "status": 200}) + "\n", encoding="utf-8")
            events = collect_access_requests([AccessLogConfig("caddy_json_access", path)], max_events=5)
        self.assertEqual(len(events), 1)
        self.assertEqual(events[0].attributes["peer_ip"], "2001:db8::2")
        self.assertEqual(events[0].attributes["path"], "/item")
        self.assertEqual(len(events[0].attributes["fingerprint"]), 64)
        self.assertNotIn("secret", json.dumps(events[0].to_dict()))

    def test_missing_access_log_is_reported_without_crashing(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            events = collect_access_requests([AccessLogConfig("nginx_access", Path(directory) / "missing.log")], max_events=5)
        self.assertEqual(len(events), 1)
        self.assertEqual(events[0].kind, "collector_unavailable")

    def test_rotated_or_truncated_log_with_no_final_newline_is_read(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "access.log"
            stamp = datetime.now(UTC).strftime("%d/%b/%Y:%H:%M:%S %z")
            path.write_bytes(f'203.0.113.9 - - [{stamp}] "GET /health?token=secret HTTP/1.1" 200 2'.encode())
            events = collect_access_requests([AccessLogConfig("nginx_access", path)], max_events=10)
        self.assertEqual(len(events), 1)
        self.assertEqual(events[0].attributes["path"], "/health")

    def test_busy_first_access_log_does_not_starve_later_configured_sources(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            stamp = datetime.now(UTC).strftime("%d/%b/%Y:%H:%M:%S %z")
            first, second = root / "first.log", root / "second.log"
            first.write_text("".join(f'203.0.113.1 - - [{stamp}] "GET /busy{i} HTTP/1.1" 200 1\n' for i in range(5)), encoding="utf-8")
            second.write_text(f'203.0.113.2 - - [{stamp}] "GET /later HTTP/1.1" 200 1\n', encoding="utf-8")
            events = collect_access_requests([AccessLogConfig("nginx_access", first), AccessLogConfig("nginx_access", second)], max_events=2)
        self.assertEqual([event.attributes["peer_ip"] for event in events], ["203.0.113.1", "203.0.113.2"])


class RequestBurstTests(unittest.TestCase):
    def test_burst_threshold_uses_window_and_emits_alert_only(self) -> None:
        config = load_config(Path(__file__).parents[1] / "config.example.json")
        events = [SecurityEvent.create(source="access_log", kind="http_request", severity="info", message="request", attributes={"peer_ip": "203.0.113.7", "fingerprint": f"{i + 1000:064x}"}) for i in range(config.request_burst.count)]
        alerts, history = detect_http_request_bursts(events, config)
        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0].attributes["action"], "alert_only")
        self.assertEqual(len(history), config.request_burst.count)

    def test_distributed_sources_do_not_collapse_into_global_ban_candidate(self) -> None:
        config = load_config(Path(__file__).parents[1] / "config.example.json")
        events = [SecurityEvent.create(source="access_log", kind="http_request", severity="info", message="request", attributes={"peer_ip": f"203.0.113.{i % 254 + 1}", "fingerprint": f"{i + 2000:064x}"}) for i in range(1, config.request_burst.count + 1)]
        alerts, _ = detect_http_request_bursts(events, config)
        self.assertEqual(alerts, [])

    def test_request_rate_ignores_events_outside_window(self) -> None:
        config = load_config(Path(__file__).parents[1] / "config.example.json")
        now = datetime.now(UTC)
        old = SecurityEvent.create(source="access_log", kind="http_request", severity="info", message="old", attributes={"peer_ip": "203.0.113.7", "fingerprint": f"{3000:064x}"})
        old = SecurityEvent(timestamp=(now - timedelta(seconds=config.request_burst.window_seconds + 2)).isoformat(), source=old.source, kind=old.kind, severity=old.severity, message=old.message, attributes=old.attributes)
        alerts, history = detect_http_request_bursts([old], config, now=now)
        self.assertEqual(alerts, [])
        self.assertEqual(history, [])

    def test_duplicate_log_lines_do_not_inflate_request_rate(self) -> None:
        config = load_config(Path(__file__).parents[1] / "config.example.json")
        line = SecurityEvent.create(source="access_log", kind="http_request", severity="info", message="request", attributes={"peer_ip": "203.0.113.9", "fingerprint": f"{4000:064x}"})
        alerts, history = detect_http_request_bursts([line, line], config)
        self.assertEqual(alerts, [])
        self.assertEqual(len(history), 1)


class CooldownTests(unittest.TestCase):
    def test_alert_cooldown_deduplicates_only_matching_signature_and_expires(self) -> None:
        now = datetime.now(UTC)
        alert = SecurityEvent.create(source="test", kind="authentication_burst", severity="high", message="burst", attributes={"peer_ip": "203.0.113.2"})
        signature = "authentication_burst:203.0.113.2:"
        recent = {signature: (now - timedelta(seconds=30)).isoformat()}
        emitted, state = apply_alert_cooldown([alert], recent, 300, now=now)
        self.assertEqual(emitted, [])
        self.assertEqual(len(state), 1)
        expired = {signature: (now - timedelta(seconds=600)).isoformat()}
        emitted, _ = apply_alert_cooldown([alert], expired, 300, now=now)
        self.assertEqual(emitted, [alert])


class ConfigValidationTests(unittest.TestCase):
    def test_authentication_burst_window_cannot_exceed_history_retention(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "config.json"
            path.write_text(json.dumps({"thresholds": {"auth_failures": {"count": 3, "window_seconds": 86400}}}), encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "window"):
                load_config(path)

    def test_unknown_log_source_and_truthy_string_boolean_are_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "config.json"
            path.write_text(json.dumps({"log_sources": [{"type": "unknown"}]}), encoding="utf-8")
            with self.assertRaises(ConfigError):
                load_config(path)
            path.write_text(json.dumps({"log_sources": [{"type": "auth_log", "enabled": "false"}]}), encoding="utf-8")
            with self.assertRaises(ConfigError):
                load_config(path)


class ObserverIntegrationTests(unittest.TestCase):
    def test_apply_snapshot_exposes_only_bounded_auth_evidence_without_persisting(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            auth = root / "auth.log"
            stamp = datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%S+00:00")
            auth.write_text("".join(
                f"{stamp} host sshd[{index}]: Failed password for invalid user sample from 8.8.8.8 port 22 ssh2\n"
                for index in range(1, 4)
            ), encoding="utf-8")
            config = root / "config.json"
            config.write_text(json.dumps({
                "log_sources": [{"type": "auth_log", "path": str(auth), "enabled": True}],
                "thresholds": {"auth_failures": {"count": 3, "window_seconds": 60}, "requests_per_ip": {"count": 120, "window_seconds": 60}, "new_listening_ports": {"enabled": False}},
                "state_path": str(root / "state.json"), "audit_path": str(root / "audit.jsonl"),
            }), encoding="utf-8")
            with mock.patch("serverroamer.cli.collect_listening_sockets", return_value=[]):
                result = __import__("serverroamer.cli", fromlist=["_run_snapshot"])._run_snapshot(config, persist=False, include_response_evidence=True)
            self.assertFalse((root / "state.json").exists())
            self.assertFalse((root / "audit.jsonl").exists())
        self.assertEqual(len(result["response_candidates"]), 1)
        self.assertEqual(len(result["response_auth_evidence"]), 3)
        self.assertEqual({item["attributes"]["peer_ip"] for item in result["response_auth_evidence"]}, {"8.8.8.8"})

    def test_one_shot_reports_audit_exhaustion_instead_of_silently_claiming_health(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            auth = root / "auth.log"
            auth.write_text("", encoding="utf-8")
            config = root / "config.json"
            config.write_text(json.dumps({"schema_version": 1, "mode": "alert_only", "max_audit_bytes": 4096, "log_sources": [{"type": "auth_log", "path": str(auth), "enabled": True}], "thresholds": {"auth_failures": {"count": 2, "window_seconds": 60}, "requests_per_ip": {"count": 10, "window_seconds": 60}, "new_listening_ports": {"enabled": False}}, "state_path": str(root / "state.json"), "audit_path": str(root / "audit.jsonl")}), encoding="utf-8")
            with mock.patch("serverroamer.cli.collect_listening_sockets", return_value=[]), mock.patch("serverroamer.cli.Store.append_audit", side_effect=OSError("Audit log size limit reached; rotate/archive it before continuing.")):
                result = run_once(config)
        self.assertEqual(result["collection_status"], "degraded")
        self.assertEqual(result["audit_status"], "full")

    def test_disk_pressure_enters_warning_in_cycle_result(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            config = root / "config.json"
            config.write_text(json.dumps({"state_path": str(root / "state.json"), "audit_path": str(root / "audit.jsonl"), "log_sources": [{"type": "auth_log", "path": str(root / "missing"), "enabled": False}]}), encoding="utf-8")
            usage = __import__("shutil")._ntuple_diskusage(total=10000, used=9500, free=500)
            with mock.patch("serverroamer.cli.collect_listening_sockets", return_value=[]), mock.patch("serverroamer.cli.shutil.disk_usage", return_value=usage):
                result = run_once(config)
        self.assertTrue(any(item["kind"] == "disk_space_warning" for item in result["alerts"]))

    def test_audit_rotation_cli_seals_archive_and_resets_live_chain(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            audit = root / "audit.jsonl"
            config = root / "config.json"
            config.write_text(json.dumps({"schema_version": 1, "mode": "alert_only", "state_path": str(root / "state.json"), "audit_path": str(audit)}), encoding="utf-8")
            Store(root / "state.json", audit).append_audit([SecurityEvent.create(source="test", kind="sample", severity="info", message="sample")])
            env = {**os.environ, "PYTHONPATH": str(Path(__file__).parents[1] / "src"), "PYTHONDONTWRITEBYTECODE": "1"}
            result = subprocess.run([sys.executable, "-m", "serverroamer.cli", "--config", str(config), "--rotate-audit"], cwd=Path(__file__).parents[1], env=env, capture_output=True, text=True, check=False)
            verification = Store(root / "state.json", audit).verify_audit()
        self.assertEqual(result.returncode, 0)
        self.assertTrue(verification["valid"])
        self.assertTrue(json.loads(result.stdout)["rotated"])

    def test_audit_verification_cli_reports_protected_chain_status(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            audit = root / "audit.jsonl"
            config = root / "config.json"
            config.write_text(json.dumps({"schema_version": 1, "mode": "alert_only", "state_path": str(root / "state.json"), "audit_path": str(audit)}), encoding="utf-8")
            Store(root / "state.json", audit).append_audit([SecurityEvent.create(source="test", kind="sample", severity="info", message="sample")])
            env = {**os.environ, "PYTHONPATH": str(Path(__file__).parents[1] / "src"), "PYTHONDONTWRITEBYTECODE": "1"}
            result = subprocess.run([sys.executable, "-m", "serverroamer.cli", "--config", str(config), "--verify-audit"], cwd=Path(__file__).parents[1], env=env, capture_output=True, text=True, check=False)
        self.assertEqual(result.returncode, 0)
        self.assertTrue(json.loads(result.stdout)["valid"])

    def test_remote_worm_cli_fails_closed_when_disabled(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            config = root / "config.json"
            config.write_text(json.dumps({"schema_version": 1, "mode": "alert_only", "state_path": str(root / "state.json"), "audit_path": str(root / "audit.jsonl"), "remote_worm": {"enabled": False}}), encoding="utf-8")
            env = {**os.environ, "PYTHONPATH": str(Path(__file__).parents[1] / "src"), "PYTHONDONTWRITEBYTECODE": "1"}
            result = subprocess.run([sys.executable, "-m", "serverroamer.cli", "--config", str(config), "--sync-audit-worm"], cwd=Path(__file__).parents[1], env=env, capture_output=True, text=True, check=False)
        self.assertEqual(result.returncode, 2)
        self.assertIn("remote_worm.enabled", result.stderr)

    def test_monitor_survives_atomic_config_replacement_and_stops_cleanly(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            auth = root / "auth.log"
            auth.write_text("", encoding="utf-8")
            config = root / "config.json"

            def replace_config(interval: int) -> None:
                payload = {"schema_version": 1, "mode": "alert_only", "interval_seconds": interval, "max_events_per_cycle": 10, "max_audit_bytes": 100000, "alert_cooldown_seconds": 30, "log_sources": [{"type": "auth_log", "path": str(auth), "enabled": True}], "thresholds": {"auth_failures": {"count": 2, "window_seconds": 60}, "requests_per_ip": {"count": 10, "window_seconds": 60}, "new_listening_ports": {"enabled": False}}, "allowlisted_ips": [], "state_path": str(root / "state.json"), "audit_path": str(root / "audit.jsonl")}
                pending = root / "config.pending"
                pending.write_text(json.dumps(payload), encoding="utf-8")
                pending.replace(config)

            replace_config(1)
            env = {**os.environ, "PYTHONPATH": str(Path(__file__).parents[1] / "src"), "PYTHONDONTWRITEBYTECODE": "1"}
            process = subprocess.Popen([sys.executable, "-m", "serverroamer.cli", "--config", str(config), "--monitor"], cwd=Path(__file__).parents[1], env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
            try:
                self.assertIsNotNone(process.stdout)
                first_output = process.stderr.readline()
                self.assertIn('"mode":"alert_only"', first_output)
                replace_config(2)
                time.sleep(0.2)
                process.send_signal(signal.SIGTERM)
                process.wait(timeout=5)
                self.assertEqual(process.returncode, 0)
            finally:
                if process.poll() is None:
                    process.kill()
                    process.wait(timeout=5)
                if process.stdout:
                    process.stdout.close()
                if process.stderr:
                    process.stderr.close()

    def test_monitor_pauses_on_invalid_config_and_resumes_when_repaired(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            auth = root / "auth.log"
            auth.write_text("", encoding="utf-8")
            config = root / "config.json"

            def replace_config(payload: dict[str, object]) -> None:
                pending = root / "config.pending"
                pending.write_text(json.dumps(payload), encoding="utf-8")
                pending.replace(config)

            payload = {"schema_version": 1, "mode": "alert_only", "interval_seconds": 1, "max_events_per_cycle": 10, "max_audit_bytes": 100000, "alert_cooldown_seconds": 30, "log_sources": [{"type": "auth_log", "path": str(auth), "enabled": True}], "thresholds": {"auth_failures": {"count": 2, "window_seconds": 60}, "requests_per_ip": {"count": 10, "window_seconds": 60}, "new_listening_ports": {"enabled": False}}, "state_path": str(root / "state.json"), "audit_path": str(root / "audit.jsonl")}
            replace_config(payload)
            env = {**os.environ, "PYTHONPATH": str(Path(__file__).parents[1] / "src"), "PYTHONDONTWRITEBYTECODE": "1"}
            process = subprocess.Popen([sys.executable, "-m", "serverroamer.cli", "--config", str(config), "--monitor"], cwd=Path(__file__).parents[1], env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
            try:
                assert process.stdout and process.stderr
                process.stderr.readline()
                replace_config({"schema_version": 1, "mode": "enforce"})
                notices = ""
                for _ in range(5):
                    line = process.stderr.readline()
                    notices += line
                    if '"monitoring_paused": true' in line:
                        break
                self.assertIn('"monitoring_paused": true', notices)
                replace_config(payload)
                process.send_signal(signal.SIGTERM)
                process.wait(timeout=5)
                self.assertEqual(process.returncode, 0)
            finally:
                if process.poll() is None:
                    process.kill()
                    process.wait(timeout=5)
                if process.stdout:
                    process.stdout.close()
                if process.stderr:
                    process.stderr.close()

    def test_one_shot_uses_temp_paths_and_reports_zero_enforcement(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            auth = root / "auth.log"
            stamp = datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%S+00:00")
            auth.write_text(f"{stamp} host sshd: Failed password for invalid user sample from 203.0.113.7 port 22 ssh2\n", encoding="utf-8")
            config = root / "config.json"
            config.write_text(json.dumps({
                "mode": "alert_only", "interval_seconds": 1, "max_events_per_cycle": 20,
                "max_audit_bytes": 100000,
                "log_sources": [{"type": "auth_log", "path": str(auth), "enabled": True}],
                "thresholds": {"auth_failures": {"count": 1, "window_seconds": 60}, "requests_per_ip": {"count": 5, "window_seconds": 60}, "new_listening_ports": {"enabled": False}},
                "allowlisted_ips": [], "state_path": str(root / "state.json"), "audit_path": str(root / "audit.jsonl"),
            }), encoding="utf-8")
            result = run_once(config)
            self.assertEqual(result["firewall_changes"], 0)
            self.assertTrue(any(item["kind"] == "authentication_burst" for item in result["alerts"]))
            self.assertTrue((root / "audit.jsonl").exists())
            self.assertTrue((root / "state.json").exists())
            self.assertEqual((root / "state.json").stat().st_mode & 0o777, 0o600)

    @unittest.skipUnless(__import__("sys").platform.startswith("linux"), "Linux-only systemd service contract")
    def test_observer_is_unprivileged_and_rollback_is_separate(self) -> None:
        unit = (Path(__file__).parents[1] / "deploy/systemd/serverroamer.service").read_text(encoding="utf-8")
        self.assertIn("User=serverroamer", unit)
        self.assertIn("NoNewPrivileges=true", unit)
        self.assertIn("ProtectSystem=strict", unit)
        self.assertIn("ProcSubset=all", unit)
        self.assertIn("ReadOnlyPaths=/proc/net", unit)
        self.assertIn("Restart=on-failure", unit)
        self.assertIn("StandardOutput=journal", unit)
        self.assertNotIn("CAP_NET_ADMIN", unit)
        rollback = (Path(__file__).parents[1] / "deploy/systemd/serverroamer-firewall-rollback.service").read_text(encoding="utf-8")
        self.assertIn("RemainAfterExit=yes", rollback)
        self.assertIn("CAP_NET_ADMIN", rollback)
        self.assertIn("ExecStop=/usr/bin/python3 /opt/serverroamer/src/serverroamer/rollback_watchdog.py --rollback-if-armed", rollback)
        metadata = json.loads((Path(__file__).parents[1] / "deploy/serverroamer.service.json").read_text(encoding="utf-8"))
        self.assertEqual(metadata["capabilities"], [])
        self.assertFalse(metadata["automatic_blocking"])

    def test_state_commit_failure_is_reported_and_next_cycle_retries(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            auth = root / "auth.log"
            stamp = datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%S+00:00")
            auth.write_text(f"{stamp} host sshd: Failed password for invalid user sample from 203.0.113.7 port 22 ssh2\n", encoding="utf-8")
            state_parent = root / "state-parent"
            state_parent.write_text("not a directory", encoding="utf-8")
            config = root / "config.json"
            config.write_text(json.dumps({
                "mode": "alert_only", "interval_seconds": 1, "max_events_per_cycle": 20,
                "max_audit_bytes": 100000,
                "log_sources": [{"type": "auth_log", "path": str(auth), "enabled": True}],
                "thresholds": {"auth_failures": {"count": 1, "window_seconds": 60}, "requests_per_ip": {"count": 5, "window_seconds": 60}, "new_listening_ports": {"enabled": False}},
                "allowlisted_ips": [], "state_path": str(state_parent / "state.json"), "audit_path": str(root / "audit.jsonl"),
            }), encoding="utf-8")
            with self.assertRaises(OSError):
                run_once(config)
            self.assertTrue((root / "audit.jsonl").exists())


class ContinuousObserverTests(unittest.TestCase):
    def test_monitor_stops_cleanly_after_one_bounded_cycle(self) -> None:
        import tempfile
        from unittest.mock import patch

        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            config = root / "config.json"
            config.write_text(json.dumps({
                "mode": "alert_only", "interval_seconds": 1, "max_events_per_cycle": 20,
                "max_audit_bytes": 100000,
                "log_sources": [{"type": "auth_log", "path": str(root / "missing.log"), "enabled": True}],
                "thresholds": {"auth_failures": {"count": 2, "window_seconds": 60}, "requests_per_ip": {"count": 5, "window_seconds": 60}, "new_listening_ports": {"enabled": False}},
                "allowlisted_ips": [], "state_path": str(root / "state.json"), "audit_path": str(root / "audit.jsonl"),
            }), encoding="utf-8")
            with patch("serverroamer.cli.run_once", side_effect=lambda p, **_kwargs: (__import__("serverroamer.cli", fromlist=["_request_stop"])._request_stop(0, None), {"mode":"alert_only"})[1]), patch("serverroamer.cli.signal.signal", return_value=None):
                run_forever(config)


if __name__ == "__main__":
    unittest.main()
