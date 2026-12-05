from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from serverroamer.models import SecurityEvent
from serverroamer.store import Store


class RollingAuditRetentionTests(unittest.TestCase):
    def test_rolling_mode_discards_oldest_records_only_after_explicit_ack(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            audit = root / "audit.jsonl"
            store = Store(root / "state.json", audit, max_audit_bytes=1200, audit_retention_policy="rolling_delete_oldest", acknowledge_audit_data_loss=True)
            events = [SecurityEvent.create(source="test", kind="entry", severity="info", message=f"record-{i}-" + "x" * 180) for i in range(12)]
            for event in events:
                store.append_audit([event])
            for index in range(12, 20):
                store.append_audit([SecurityEvent.create(source="test", kind="entry", severity="info", message=f"later-{index}-" + "y" * 180)])
            records = [json.loads(line) for line in audit.read_text(encoding="utf-8").splitlines()]
            self.assertLessEqual(audit.stat().st_size, 1200)
            self.assertTrue(records)
            self.assertTrue(any("later-19" in record["message"] for record in records))
            self.assertEqual(records[0]["integrity"]["previous"], "0" * 64)
            self.assertEqual(records[0]["integrity"]["sequence"], 1)
            self.assertTrue(store.verify_audit()["valid"])
            status = store.audit_retention_status()
            self.assertEqual(status["audit_retention_policy"], "rolling_delete_oldest")
            self.assertTrue(status["rolling_loss_acknowledged"])
            self.assertEqual(records[0]["kind"], "audit_history_truncated")
            self.assertGreaterEqual(records[0]["attributes"]["records_evicted"], 0)
            self.assertEqual(sum(record["kind"] == "audit_history_truncated" for record in records), 1)
            self.assertGreater(records[0]["attributes"]["records_evicted"], 0)
            self.assertTrue(any("later-19" in record["message"] for record in records))
            self.assertTrue(store.verify_audit()["valid"])

    def test_rolling_mode_refuses_without_explicit_acknowledgement(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            with self.assertRaisesRegex(ValueError, "explicit audit data-loss acknowledgement"):
                Store(Path(directory) / "state.json", Path(directory) / "audit.jsonl", audit_retention_policy="rolling_delete_oldest")

    def test_default_sealed_policy_still_fails_closed_at_size_limit(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            store = Store(Path(directory) / "state.json", Path(directory) / "audit.jsonl", max_audit_bytes=300)
            event = SecurityEvent.create(source="test", kind="entry", severity="info", message="x" * 250)
            with self.assertRaisesRegex(OSError, "size limit reached"):
                store.append_audit([event])

    def test_invalid_existing_audit_is_never_rewritten_by_rolling_policy(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            audit = root / "audit.jsonl"
            audit.write_text("not valid json\n", encoding="utf-8")
            audit.chmod(0o600)
            store = Store(root / "state.json", audit, max_audit_bytes=1200, audit_retention_policy="rolling_delete_oldest", acknowledge_audit_data_loss=True)
            event = SecurityEvent.create(source="test", kind="entry", severity="info", message="incoming")
            with self.assertRaisesRegex(OSError, "malformed"):
                store.append_audit([event])
            self.assertEqual(audit.read_text(encoding="utf-8"), "not valid json\n")

    def test_invalid_existing_audit_chain_is_not_rewritten(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            audit = root / "audit.jsonl"
            audit.write_text("{}\n", encoding="utf-8")
            audit.chmod(0o600)
            store = Store(root / "state.json", audit, max_audit_bytes=1200, audit_retention_policy="rolling_delete_oldest", acknowledge_audit_data_loss=True)
            event = SecurityEvent.create(source="test", kind="entry", severity="info", message="trigger-prune-" + "z" * 180)
            with self.assertRaisesRegex(OSError, "malformed"):
                store.append_audit([event])
            self.assertEqual(audit.read_text(encoding="utf-8"), "{}\n")

    def test_partial_tail_is_not_deleted_or_rewritten(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            audit = root / "audit.jsonl"
            audit.write_text('{"partial":', encoding="utf-8")
            audit.chmod(0o600)
            store = Store(root / "state.json", audit, max_audit_bytes=1200, audit_retention_policy="rolling_delete_oldest", acknowledge_audit_data_loss=True)
            event = SecurityEvent.create(source="test", kind="entry", severity="info", message="trigger-prune")
            with self.assertRaisesRegex(OSError, "incomplete JSONL record"):
                store.append_audit([event])
            self.assertEqual(audit.read_text(encoding="utf-8"), '{"partial":')

    def test_growth_after_cap_increase_prunes_only_after_chain_verification(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            audit = root / "audit.jsonl"
            rolling = Store(root / "state.json", audit, max_audit_bytes=1200, audit_retention_policy="rolling_delete_oldest", acknowledge_audit_data_loss=True)
            rolling.append_audit([SecurityEvent.create(source="test", kind="entry", severity="info", message="new-" + "n" * 180)])
            records = [json.loads(line) for line in audit.read_text(encoding="utf-8").splitlines()]
            self.assertLessEqual(audit.stat().st_size, 1200)
            self.assertEqual(records[0]["kind"], "audit_history_truncated")
            self.assertTrue(any("new-" in record["message"] for record in records))
            self.assertTrue(rolling.verify_audit()["valid"])


if __name__ == "__main__":
    unittest.main()
