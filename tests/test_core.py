from __future__ import annotations

import json
import multiprocessing
import os
import tempfile
import unittest
from datetime import datetime
from pathlib import Path

from serverroamer.config import ConfigError, load_config
from serverroamer.detection import (
    detect_auth_bursts,
    detect_new_listeners,
    detect_resource_pressure,
    detect_security_update_alerts,
    detect_storage_pressure,
    firewall_candidates,
)
from serverroamer.models import SecurityEvent
from serverroamer.response import NftablesResponsePolicy, build_temporary_block_plan
from serverroamer.store import Store


def _append_audit_safely(store: Store, events: list[SecurityEvent]) -> None:
    try:
        store.append_audit(events)
    except OSError:
        # A full audit log is the expected outcome for some writers in this race.
        pass


class ConfigTests(unittest.TestCase):
    def test_non_aws_s3_compatible_endpoint_requires_https_and_explicit_provider(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            config_path = Path(directory) / "config.json"
            config_path.write_text(json.dumps({"remote_worm": {"enabled": True, "bucket": "audit-bucket-example", "region": "eu-west-1"}, "remote_worm_provider": {"provider": "s3_compatible", "endpoint_url": "https://object.example.test"}}), encoding="utf-8")
            self.assertTrue(load_config(config_path).remote_worm_enabled)
        with tempfile.TemporaryDirectory() as directory:
            config_path = Path(directory) / "config.json"
            config_path.write_text(json.dumps({"remote_worm": {"enabled": True, "bucket": "audit-bucket-example", "region": "eu-west-1"}, "remote_worm_provider": {"provider": "s3_compatible", "endpoint_url": "http://object.example.test"}}), encoding="utf-8")
            with self.assertRaises(ConfigError):
                load_config(config_path)

    def test_s3_compatible_worm_endpoint_rejects_url_userinfo(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            config_path = Path(directory) / "config.json"
            config_path.write_text(json.dumps({"remote_worm_provider": {"provider": "s3_compatible", "endpoint_url": "https://user:secret@object.example.test"}}), encoding="utf-8")
            with self.assertRaises(ConfigError):
                load_config(config_path)

    def test_s3_compatible_region_uses_provider_region_token_not_aws_pattern(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            config_path = Path(directory) / "config.json"
            config_path.write_text(json.dumps({"remote_worm": {"enabled": True, "bucket": "audit-bucket-example", "region": "eu2", "prefix": "host-a"}, "remote_worm_provider": {"provider": "s3_compatible", "endpoint_url": "https://objects.example.test"}}), encoding="utf-8")
            self.assertTrue(load_config(config_path).remote_worm_enabled)

    def test_s3_compatible_provider_requires_remote_worm_enabled(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            config_path = Path(directory) / "config.json"
            config_path.write_text(json.dumps({"remote_worm_provider": {"provider": "s3_compatible", "endpoint_url": "https://objects.example.test"}}), encoding="utf-8")
            with self.assertRaises(ConfigError):
                load_config(config_path)

    def test_remote_worm_static_credential_env_names_are_paired_and_validated(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "config.json"
            path.write_text(json.dumps({"remote_worm": {"access_key_env": "STORE_ACCESS_KEY"}}), encoding="utf-8")
            with self.assertRaises(ConfigError):
                load_config(path)
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "config.json"
            path.write_text(json.dumps({"remote_worm": {"access_key_env": "bad-name", "secret_key_env": "STORE_SECRET_KEY"}}), encoding="utf-8")
            with self.assertRaises(ConfigError):
                load_config(path)



    def test_dependency_requirements_path_is_explicitly_configured(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "config.json"
            requirements = Path(directory) / "app-requirements.txt"
            path.write_text(json.dumps({"security_scan": {"dependency_requirements": str(requirements)}}), encoding="utf-8")
            self.assertEqual(load_config(path).dependency_requirements, requirements)

    def test_dependency_requirements_reject_non_string_path(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "config.json"
            path.write_text(json.dumps({"security_scan": {"dependency_requirements": ["a==1"]}}), encoding="utf-8")
            with self.assertRaises(ConfigError):
                load_config(path)

    def test_unknown_schema_version_is_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "config.json"
            path.write_text(json.dumps({"schema_version": 2}), encoding="utf-8")
            with self.assertRaises(ConfigError):
                load_config(path)

    def test_oversized_config_is_rejected_before_json_parse(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "config.json"
            path.write_bytes(b" " * 1_000_001)
            with self.assertRaises(ConfigError):
                load_config(path)

    def test_enforcement_mode_is_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "config.json"
            path.write_text(json.dumps({"mode": "enforce"}), encoding="utf-8")
            with self.assertRaises(ConfigError):
                load_config(path)

    def test_unbounded_threshold_is_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "config.json"
            path.write_text(json.dumps({"thresholds": {"auth_failures": {"count": 0}}}), encoding="utf-8")
            with self.assertRaises(ConfigError):
                load_config(path)

    def test_config_collection_limits_are_enforced(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "config.json"
            path.write_text(json.dumps({"log_sources": [{"type": "auth_log"}] * 65}), encoding="utf-8")
            with self.assertRaises(ConfigError):
                load_config(path)

    def test_invalid_utf8_config_is_rejected_as_config_error(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "config.json"
            path.write_bytes(b"{\xff}")
            with self.assertRaises(ConfigError):
                load_config(path)

    def test_unknown_configuration_keys_are_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "config.json"
            path.write_text(json.dumps({"mode": "alert_only", "mdoe": "enforce"}), encoding="utf-8")
            with self.assertRaises(ConfigError):
                load_config(path)

    def test_config_symlink_and_fifo_are_rejected_without_blocking(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            target = root / "target.json"
            target.write_text("{}", encoding="utf-8")
            link = root / "link.json"
            link.symlink_to(target)
            with self.assertRaises(ConfigError):
                load_config(link)
            fifo = root / "config.fifo"
            os.mkfifo(fifo)
            with self.assertRaises(ConfigError):
                load_config(fifo)

    def test_remote_worm_requires_bucket_and_region_when_enabled(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            config = Path(directory) / "config.json"
            config.write_text(json.dumps({"remote_worm": {"enabled": True}}), encoding="utf-8")
            with self.assertRaises(ConfigError):
                load_config(config)

    def test_remote_worm_config_accepts_disabled_placeholder_and_valid_enabled_values(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            config = Path(directory) / "config.json"
            config.write_text(json.dumps({"remote_worm": {"enabled": False, "bucket": "", "region": ""}}), encoding="utf-8")
            self.assertFalse(load_config(config).remote_worm_enabled)
            config.write_text(json.dumps({"remote_worm": {"enabled": True, "bucket": "serverroamer-audit", "region": "us-east-1"}}), encoding="utf-8")
            loaded = load_config(config)
            self.assertTrue(loaded.remote_worm_enabled)
            self.assertEqual(loaded.remote_worm_retention_days, 3650)

    def test_remote_worm_rejects_invalid_bucket_region_and_prefix(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            config = Path(directory) / "config.json"
            for remote in (
                {"enabled": True, "bucket": "Bad_Bucket", "region": "us-east-1"},
                {"enabled": True, "bucket": "valid-bucket", "region": "not-a-region"},
                {"enabled": True, "bucket": "valid-bucket", "region": "us-east-1", "prefix": "../escape"},
            ):
                config.write_text(json.dumps({"remote_worm": remote}), encoding="utf-8")
                with self.assertRaises(ConfigError):
                    load_config(config)


class DetectionTests(unittest.TestCase):
    def test_storage_pressure_warns_before_audit_cap_or_disk_exhaustion(self):
        audit = detect_storage_pressure(audit_bytes=850, audit_limit_bytes=1000, disk_free_bytes=100, disk_total_bytes=10000)
        self.assertEqual([item.kind for item in audit], ["audit_capacity_warning", "disk_space_warning"])
        self.assertEqual(audit[0].attributes["used_percent"], 85.0)
        self.assertEqual(audit[1].attributes["action"], "alert_only")

    def test_storage_pressure_rejects_bad_measurements_and_is_quiet_below_threshold(self):
        self.assertEqual(detect_storage_pressure(audit_bytes=-1, audit_limit_bytes=1000, disk_free_bytes=9000, disk_total_bytes=10000), [])
        self.assertEqual(detect_storage_pressure(audit_bytes=100, audit_limit_bytes=1000, disk_free_bytes=8000, disk_total_bytes=10000), [])

    def test_security_update_detection_alerts_with_counts_but_not_cve_claim(self):
        event = SecurityEvent.create(source="apt_security_updates", kind="security_update_status", severity="medium", message="updates", attributes={"distribution": "ubuntu", "available_standard_security_updates": 2, "pending_esm_apps_updates": 5})
        alerts = detect_security_update_alerts([event])
        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0].kind, "security_updates_available")
        self.assertEqual(alerts[0].attributes["not_a_cve_verdict"], True)
        self.assertEqual(detect_security_update_alerts([SecurityEvent.create(source="apt", kind="security_update_status", severity="info", message="none", attributes={"available_standard_security_updates": 0, "pending_esm_apps_updates": 0})]), [])

    def test_resource_pressure_alert_is_explainable_and_alert_only(self) -> None:
        event = SecurityEvent.create(source="procfs", kind="host_memory_observed", severity="info", message="memory", attributes={"memory_total_kib": 1000, "memory_available_kib": 25})
        alerts = detect_resource_pressure([event])
        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0].kind, "low_memory_pressure")
        self.assertEqual(alerts[0].attributes["action"], "alert_only")
        self.assertEqual(alerts[0].attributes["available_percent"], 2.5)

    def test_resource_pressure_ignores_invalid_and_boundary_values(self) -> None:
        invalid = SecurityEvent.create(source="procfs", kind="host_memory_observed", severity="info", message="bad", attributes={"memory_total_kib": 0, "memory_available_kib": 0})
        boundary = SecurityEvent.create(source="procfs", kind="host_memory_observed", severity="info", message="ok", attributes={"memory_total_kib": 1000, "memory_available_kib": 51})
        self.assertEqual(detect_resource_pressure([invalid, boundary]), [])

    def test_threshold_emits_alert_only_event(self) -> None:
        config = load_config(Path(__file__).parents[1] / "config.example.json")
        events = [SecurityEvent.create(source="test", kind="authentication_failure", severity="info", message="failed", attributes={"peer_ip": "203.0.113.8", "fingerprint": f"{i:064x}"}) for i in range(10)]
        alerts = detect_auth_bursts(events, config)[0]
        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0].kind, "authentication_burst")
        self.assertEqual(alerts[0].attributes["action"], "alert_only")

    def test_unknown_peer_is_not_promoted_to_ip_block_action(self) -> None:
        config = load_config(Path(__file__).parents[1] / "config.example.json")
        events = [SecurityEvent.create(source="test", kind="authentication_failure", severity="info", message="failed", attributes={"fingerprint": f"{i + 100:064x}"}) for i in range(10)]
        alert = detect_auth_bursts(events, config)[0][0]
        self.assertIsNone(alert.attributes["peer_ip"])
        self.assertEqual(alert.attributes["action"], "alert_only")

    def test_invalid_listener_attributes_are_ignored(self) -> None:
        with self.assertRaises(ValueError):
            SecurityEvent.create(source="test", kind="listening_socket_observed", severity="info", message="bad", attributes={"protocol": "udp", "local_address": "0.0.0.0", "state": "UNCONN", "port": 99999})

    def test_new_listener_alert_distinguishes_bind_address_for_same_port(self) -> None:
        current = [
            SecurityEvent.create(source="proc_net", kind="listening_socket_observed", severity="info", message="listener", attributes={"protocol": "tcp", "local_address": "0.0.0.0", "port": 22, "state": "LISTEN", "pid": "123", "process": "sshd"}),
            SecurityEvent.create(source="proc_net", kind="listening_socket_observed", severity="info", message="listener", attributes={"protocol": "tcp", "local_address": "192.0.2.10", "port": 22, "state": "LISTEN", "pid": "456", "process": "other"}),
        ]
        alerts = detect_new_listeners(current, {("tcp", "0.0.0.0", 22)})
        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0].attributes["local_address"], "192.0.2.10")

    def test_firewall_candidates_are_limited_to_valid_public_peers_and_never_auto_apply(self) -> None:
        alerts = [
            SecurityEvent.create(source="detection", kind="authentication_burst", severity="high", message="burst", attributes={"peer_ip": "8.8.8.8"}),
            SecurityEvent.create(source="detection", kind="authentication_burst", severity="high", message="loopback", attributes={"peer_ip": "127.0.0.1"}),
            SecurityEvent.create(source="detection", kind="http_request_burst", severity="medium", message="rate", attributes={"peer_ip": "1.1.1.1"}),
            SecurityEvent.create(source="detection", kind="authentication_burst", severity="high", message="missing", attributes={}),
        ]
        self.assertEqual(firewall_candidates(alerts), ["8.8.8.8"])
        self.assertEqual(firewall_candidates(alerts, allowlist=("8.8.8.8",)), [])

    def test_all_open_ports_policy_does_not_approve_source_ip_blocks(self) -> None:
        alert = SecurityEvent.create(source="detection", kind="authentication_burst", severity="high", message="auth", attributes={"peer_ip": "8.8.8.8", "count": 10})
        self.assertEqual(build_temporary_block_plan([alert], NftablesResponsePolicy(enabled=False, dry_run=True)), ())

    def test_alert_timestamps_are_utc_even_for_non_utc_events(self) -> None:
        config = load_config(Path(__file__).parents[1] / "config.example.json")
        events = [SecurityEvent(timestamp="2026-12-03T12:00:00+05:30", source="test", kind="authentication_failure", severity="info", message="failed", attributes={"peer_ip": "203.0.113.8", "fingerprint": f"{i + 200:064x}"}) for i in range(config.auth_failures.count)]
        alerts, _ = detect_auth_bursts(events, config, now=datetime.fromisoformat("2026-12-03T06:30:00+00:00"))
        self.assertEqual(len(alerts), 1)

    def test_replayed_auth_log_entries_do_not_retrigger_bursts(self) -> None:
        config = load_config(Path(__file__).parents[1] / "config.example.json")
        events = [SecurityEvent.create(source="test", kind="authentication_failure", severity="info", message="failed", attributes={"peer_ip": "203.0.113.8", "fingerprint": f"{i + 300:064x}"}) for i in range(config.auth_failures.count)]
        alerts, history = detect_auth_bursts(events, config)
        self.assertEqual(len(alerts), 1)
        self.assertEqual(len(history), config.auth_failures.count)

        alerts, next_history = detect_auth_bursts(events, config, history=history)
        self.assertEqual(alerts, [])
        self.assertEqual(next_history, history)


class StoreTests(unittest.TestCase):
    def test_audit_retention_status_is_read_only_and_reports_safe_next_cap(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            audit = root / "audit.jsonl"
            store = Store(root / "state.json", audit)
            store.append_audit([SecurityEvent.create(source="test", kind="sample", severity="info", message="first")])
            archive = store.rotate_audit(retain=3)
            before = audit.read_bytes()
            status = store.audit_retention_status()
            self.assertEqual(status["sealed_archive_count"], 1)
            self.assertEqual(status["minimum_safe_retention_cap"], 2)
            self.assertTrue(status["audit_valid"])
            self.assertTrue(archive.exists())
            self.assertEqual(audit.read_bytes(), before)

    def test_archive_retention_limit_refuses_rotation_without_deleting_evidence(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            audit = root / "audit.jsonl"
            store = Store(root / "state.json", audit)
            store.append_audit([SecurityEvent.create(source="test", kind="sample", severity="info", message="first")])
            archive = store.rotate_audit(retain=1)
            store.append_audit([SecurityEvent.create(source="test", kind="sample", severity="info", message="second")])
            before = audit.read_bytes()
            with self.assertRaisesRegex(OSError, "retention limit reached"):
                store.rotate_audit(retain=1)
            self.assertEqual(audit.read_bytes(), before)
            self.assertTrue(archive.exists())
            self.assertTrue(store.verify_audit()["valid"])

    def test_archives_ignore_symlinks_and_only_rotate_regular_chains(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            audit = root / "audit.jsonl"
            store = Store(root / "state.json", audit)
            store.append_audit([SecurityEvent.create(source="test", kind="sample", severity="info", message="archive")])
            fake = root / "audit.jsonl.999.sealed"
            fake.symlink_to(root / "missing-target")
            archive = store.rotate_audit(retain=1)
            self.assertFalse(fake.exists())
            self.assertTrue(archive.exists())

    def test_audit_rotation_verifies_seals_and_starts_new_chain(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            audit = root / "audit.jsonl"
            store = Store(root / "state.json", audit)
            store.append_audit([SecurityEvent.create(source="test", kind="sample", severity="info", message="before")])
            archive = store.rotate_audit()
            self.assertTrue(archive.exists())
            self.assertEqual(archive.stat().st_mode & 0o777, 0o400)
            self.assertTrue(store.verify_audit()["valid"])
            store.append_audit([SecurityEvent.create(source="test", kind="sample", severity="info", message="after")])
            self.assertTrue(store.verify_audit()["valid"])
            self.assertIn("before", archive.read_text(encoding="utf-8"))

    def test_archive_glob_removal_never_follows_symlinks(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            audit = root / "audit.jsonl"
            store = Store(root / "state.json", audit)
            store.append_audit([SecurityEvent.create(source="test", kind="sample", severity="info", message="first")])
            store.rotate_audit(retain=1)
            second_fake = root / "audit.jsonl.999.deadbeef0000.sealed"
            second_fake.symlink_to(root / "target")
            store.append_audit([SecurityEvent.create(source="test", kind="sample", severity="info", message="second")])
            second = store.rotate_audit(retain=2)
            self.assertTrue(second.exists())
            self.assertTrue(second.read_text(encoding="utf-8"))
            self.assertFalse(second_fake.exists())

    def test_audit_rotation_refuses_tampered_chain_and_preserves_original(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            audit = root / "audit.jsonl"
            store = Store(root / "state.json", audit)
            store.append_audit([SecurityEvent.create(source="test", kind="sample", severity="info", message="original")])
            original = audit.read_bytes()
            audit.write_bytes(original.replace(b"original", b"modified"))
            with self.assertRaises(OSError):
                store.rotate_audit()
            self.assertEqual(audit.read_bytes(), original.replace(b"original", b"modified"))

    def test_audit_anchor_deletion_is_detected(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            audit = root / "audit.jsonl"
            store = Store(root / "state.json", audit)
            store.append_audit([SecurityEvent.create(source="test", kind="sample", severity="info", message="sample")])
            audit.with_name(audit.name + ".anchor").unlink()
            self.assertFalse(store.verify_audit()["valid"])

    def test_appending_after_audit_tamper_fails_closed(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            audit = root / "audit.jsonl"
            store = Store(root / "state.json", audit)
            store.append_audit([SecurityEvent.create(source="test", kind="sample", severity="info", message="first")])
            original = audit.read_bytes()
            audit.write_bytes(original.replace(b"first", b"other"))
            with self.assertRaises(OSError):
                store.append_audit([SecurityEvent.create(source="test", kind="sample", severity="info", message="second")])
            self.assertFalse(store.verify_audit()["valid"])

    def test_partial_audit_tail_is_detected_and_not_extended(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            audit = root / "audit.jsonl"
            store = Store(root / "state.json", audit)
            store.append_audit([SecurityEvent.create(source="test", kind="sample", severity="info", message="first")])
            with audit.open("ab") as handle:
                handle.write(b"partial")
            with self.assertRaises(OSError):
                store.append_audit([SecurityEvent.create(source="test", kind="sample", severity="info", message="second")])
            self.assertFalse(store.verify_audit()["valid"])

    def test_audit_checkpoint_rejects_malformed_json_shape(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            audit = root / "audit.jsonl"
            store = Store(root / "state.json", audit)
            store.append_audit([SecurityEvent.create(source="test", kind="sample", severity="info", message="first")])
            audit.with_name(audit.name + ".anchor").write_text("[]", encoding="utf-8")
            self.assertFalse(store.verify_audit()["valid"])

    def test_audit_chain_detects_modified_and_reordered_records(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            audit = root / "audit.jsonl"
            store = Store(root / "state.json", audit)
            events = [SecurityEvent.create(source="test", kind=f"sample_{n}", severity="info", message="sample") for n in range(2)]
            store.append_audit(events)
            self.assertTrue(store.verify_audit()["valid"])
            records = audit.read_text(encoding="utf-8").splitlines()
            first = json.loads(records[0])
            first["message"] = "tampered"
            audit.write_text(json.dumps(first) + "\n" + records[1] + "\n", encoding="utf-8")
            self.assertFalse(store.verify_audit()["valid"])

    def test_audit_verification_rejects_blank_jsonl_records_and_append_stays_closed(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            audit = root / "audit.jsonl"
            store = Store(root / "state.json", audit)
            store.append_audit([SecurityEvent.create(source="test", kind="sample", severity="info", message="sample")])
            with audit.open("ab") as handle:
                handle.write(b"\n")
            self.assertFalse(store.verify_audit()["valid"])
            with self.assertRaises(OSError):
                store.append_audit([SecurityEvent.create(source="test", kind="sample", severity="info", message="later")])

    def test_audit_verification_rejects_unterminated_final_jsonl_record(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            audit = root / "audit.jsonl"
            store = Store(root / "state.json", audit)
            store.append_audit([SecurityEvent.create(source="test", kind="sample", severity="info", message="sample")])
            audit.write_bytes(audit.read_bytes().rstrip(b"\n"))
            self.assertFalse(store.verify_audit()["valid"])

    def test_audit_chain_rejects_boolean_sequence_number(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            audit = root / "audit.jsonl"
            store = Store(root / "state.json", audit)
            store.append_audit([SecurityEvent.create(source="test", kind="sample", severity="info", message="sample")])
            record = json.loads(audit.read_text(encoding="utf-8"))
            record["integrity"]["sequence"] = True
            audit.write_text(json.dumps(record) + "\n", encoding="utf-8")
            self.assertFalse(store.verify_audit()["valid"])

    def test_audit_append_rejects_oversized_single_record(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            store = Store(root / "state.json", root / "audit.jsonl")
            oversized = SecurityEvent.create(source="test", kind="sample", severity="info", message="sample", attributes={"detail": "x" * 65_400})
            with self.assertRaises(OSError):
                store.append_audit([oversized])
            self.assertFalse((root / "audit.jsonl").exists())

    def test_audit_fifo_path_is_rejected_without_blocking(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            audit = root / "audit.jsonl"
            os.mkfifo(audit)
            store = Store(root / "state.json", audit)
            with self.assertRaises(OSError):
                store.append_audit([SecurityEvent.create(source="test", kind="sample", severity="info", message="x")])

    def test_state_and_audit_symlinks_are_not_followed(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            secret = root / "target"
            secret.write_text("untouched", encoding="utf-8")
            state = root / "state.json"
            state.symlink_to(secret)
            store = Store(state, root / "audit.jsonl")
            self.assertEqual(store.load_state(), {})
            with self.assertRaises(OSError):
                store.save_state({"a": 1})
            audit = root / "audit.jsonl"
            audit.symlink_to(secret)
            with self.assertRaises(OSError):
                store.append_audit([SecurityEvent.create(source="test", kind="sample", severity="info", message="sample")])
            self.assertEqual(secret.read_text(encoding="utf-8"), "untouched")

    def test_concurrent_audit_writers_do_not_exceed_size_cap(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            store = Store(root / "state.json", root / "audit.jsonl", max_audit_bytes=2500)
            event = SecurityEvent.create(source="test", kind="sample", severity="info", message="parallel")
            processes = [multiprocessing.Process(target=_append_audit_safely, args=(store, [event] * 4)) for _ in range(10)]
            for process in processes:
                process.start()
            for process in processes:
                process.join(timeout=5)
            self.assertTrue(all(not process.is_alive() for process in processes))
            self.assertLessEqual((root / "audit.jsonl").stat().st_size, 2500)
            records = [json.loads(line) for line in (root / "audit.jsonl").read_text(encoding="utf-8").splitlines()]
            self.assertTrue(records)
            self.assertTrue(all(record["kind"] == "sample" for record in records))

    def test_state_and_audit_are_private_and_round_trip(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            store = Store(root / "state.json", root / "audit.jsonl")
            store.save_state({"listeners": [["tcp", 8080]]})
            store.append_audit([SecurityEvent.create(source="test", kind="sample", severity="info", message="sample")])
            self.assertEqual(store.load_state()["listeners"], [["tcp", 8080]])
            self.assertEqual((root / "state.json").stat().st_mode & 0o777, 0o600)
            self.assertEqual((root / "audit.jsonl").stat().st_mode & 0o777, 0o600)

    def test_audit_size_is_bounded(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            store = Store(root / "state.json", root / "audit.jsonl", max_audit_bytes=10)
            with self.assertRaises(OSError):
                store.append_audit([SecurityEvent.create(source="test", kind="sample", severity="info", message="message longer than bound")])

    def test_audit_anchor_and_lock_are_private(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            audit = root / "audit.jsonl"
            store = Store(root / "state.json", audit)
            store.append_audit([SecurityEvent.create(source="test", kind="sample", severity="info", message="sample")])
            for suffix in (".anchor", ".lock"):
                self.assertEqual((root / f"audit.jsonl{suffix}").stat().st_mode & 0o777, 0o600)

    def test_local_checkpoint_chain_is_not_claimed_as_admin_proof(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            store = Store(root / "state.json", root / "audit.jsonl")
            store.append_audit([SecurityEvent.create(source="test", kind="sample", severity="info", message="first")])
            # Same-UID admins can replace both local files; remote WORM is the separate trust anchor.
            local_anchor = root / "audit.jsonl.anchor"
            local_anchor.write_text(json.dumps({"version": 1, "hash": "0" * 64, "sequence": 0}), encoding="utf-8")
            (root / "audit.jsonl").write_bytes(b"")
            self.assertTrue(store.verify_audit()["valid"])

    def test_audit_parent_symlink_is_refused(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            real = root / "real"
            real.mkdir(mode=0o700)
            parent = root / "alias"
            parent.symlink_to(real, target_is_directory=True)
            store = Store(root / "state.json", parent / "audit.jsonl")
            with self.assertRaises(OSError):
                store.append_audit([SecurityEvent.create(source="test", kind="sample", severity="info", message="x")])

    def test_audit_rejects_non_json_nan_and_infinite_values(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            store = Store(root / "state.json", root / "audit.jsonl")
            event = SecurityEvent.create(source="test", kind="sample", severity="info", message="bad", attributes={"value": float("nan")})
            with self.assertRaises(OSError):
                store.append_audit([event])


if __name__ == "__main__":
    unittest.main()
