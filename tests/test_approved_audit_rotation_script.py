from __future__ import annotations

import unittest
from pathlib import Path

ROOT = Path(__file__).parents[1]


class ApprovedAuditRotationScriptTests(unittest.TestCase):
    def test_local_rotation_script_preserves_existing_archives_and_checks_chain(self) -> None:
        script = (ROOT / "deploy" / "rotate-audit-once.sh").read_text(encoding="utf-8")
        self.assertIn("--audit-retention-status", script)
        self.assertIn("--rotate-audit", script)
        self.assertIn("--retain-audit-archives", script)
        self.assertIn("old_names <= new_names", script)
        self.assertIn("no remote WORM copy is verified", script)
        self.assertNotIn("--sync-audit-worm", script)

    def test_local_rotation_requires_valid_near_full_audit_and_preserves_cap(self) -> None:
        script = (ROOT / "deploy" / "rotate-audit-once.sh").read_text(encoding="utf-8")
        self.assertIn('d.get("audit_valid") is True', script)
        self.assertIn("usage>=90", script)
        self.assertIn('"retention":n+1', script)
        self.assertNotIn("unlink(", script)


if __name__ == "__main__":
    unittest.main()
