from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from serverroamer.config import ConfigError, load_config


class AuditRetentionConfigTests(unittest.TestCase):
    def test_rolling_policy_rejects_non_boolean_loss_acknowledgement(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "config.json"
            path.write_text(json.dumps({"audit_retention_policy": "rolling_delete_oldest", "audit_retention_acknowledge_data_loss": "yes"}), encoding="utf-8")
            with self.assertRaisesRegex(ConfigError, "must be true or false"):
                load_config(path)

    def test_rolling_policy_requires_explicit_data_loss_acknowledgement(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "config.json"
            path.write_text(json.dumps({"audit_retention_policy": "rolling_delete_oldest"}), encoding="utf-8")
            with self.assertRaisesRegex(ConfigError, "requires audit_retention_acknowledge_data_loss=true"):
                load_config(path)

    def test_rolling_policy_accepts_ack_and_bounded_custom_size(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "config.json"
            path.write_text(json.dumps({"audit_retention_policy": "rolling_delete_oldest", "audit_retention_acknowledge_data_loss": True, "max_audit_bytes": 200_000_000}), encoding="utf-8")
            with self.assertRaisesRegex(ConfigError, "max_audit_bytes"):
                load_config(path)
            path.write_text(json.dumps({"audit_retention_policy": "rolling_delete_oldest", "audit_retention_acknowledge_data_loss": True, "max_audit_bytes": 10_000_000}), encoding="utf-8")
            config = load_config(path)
            self.assertEqual(config.audit_retention_policy, "rolling_delete_oldest")
            self.assertEqual(config.max_audit_bytes, 10_000_000)

    def test_default_remains_sealed_archive_policy_at_two_megabytes(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "config.json"
            path.write_text("{}", encoding="utf-8")
            config = load_config(path)
            self.assertEqual(config.max_audit_bytes, 2_000_000)
            self.assertEqual(config.audit_retention_policy, "sealed_archive_cap")
            self.assertFalse(config.audit_retention_acknowledge_data_loss)

    def test_configuration_can_raise_the_active_audit_cap_to_ten_megabytes(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "config.json"
            path.write_text(json.dumps({"max_audit_bytes": 10_000_000}), encoding="utf-8")
            self.assertEqual(load_config(path).max_audit_bytes, 10_000_000)


if __name__ == "__main__":
    unittest.main()
