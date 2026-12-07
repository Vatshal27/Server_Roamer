import json
import tempfile
import unittest

from pathlib import Path
from serverroamer.unique_audit import UniqueAudit


def event(fingerprint, timestamp="2026-12-06T10:00:00+00:00"):
    return {
        "timestamp": timestamp,
        "source": "auth_log",
        "kind": "authentication_failure",
        "severity": "info",
        "message": "Authentication failure",
        "attributes": {
            "fingerprint": fingerprint,
            "peer_ip": None,
        },
    }


class UniqueAuditTests(unittest.TestCase):

    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.path = Path(self.directory.name) / "audit_unique.jsonl"

    def test_duplicates(self):
        result = UniqueAudit(self.path).append([
            event("a"), event("a"), event("a")
        ])

        self.assertEqual(result["added"], 1)
        self.assertEqual(result["duplicates_skipped"], 2)

    def test_new_events(self):
        result = UniqueAudit(self.path).append([
            event("a"), event("b")
        ])

        self.assertEqual(result["total_unique"], 2)

    def test_restart_persistence(self):
        UniqueAudit(self.path).append([event("a")])

        result = UniqueAudit(self.path).append([event("a")])

        self.assertEqual(result["added"], 0)
        self.assertEqual(result["total_unique"], 1)

    def test_timestamp_does_not_duplicate(self):
        UniqueAudit(self.path).append([event("a")])

        result = UniqueAudit(self.path).append([
            event("a", "2026-12-06T11:00:00+00:00")
        ])

        self.assertEqual(result["added"], 0)

    def test_tampering_detected(self):
        UniqueAudit(self.path).append([event("a")])

        record = json.loads(self.path.read_text())
        record["message"] = "Modified record"

        self.path.write_text(json.dumps(record) + "\n")

        with self.assertRaises(RuntimeError):
            UniqueAudit(self.path).append([event("b")])


if __name__ == "__main__":
    unittest.main()
