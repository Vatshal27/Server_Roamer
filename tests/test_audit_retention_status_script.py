from __future__ import annotations

import unittest
from pathlib import Path

ROOT = Path(__file__).parents[1]


class AuditRetentionStatusScriptTests(unittest.TestCase):
    def test_status_script_stages_checkout_outside_private_home_and_runs_as_service(self) -> None:
        script = (ROOT / "deploy" / "audit-retention-status.sh").read_text(encoding="utf-8")
        self.assertIn("mktemp -d /run/serverroamer-audit-status.", script)
        self.assertIn('install -d -o root -g "$SERVICE_GROUP" -m 0750', script)
        self.assertIn('runuser -u "$SERVICE_USER"', script)
        self.assertIn("--audit-retention-status", script)
        self.assertNotIn("chmod 755 /home", script)

    def test_status_script_does_not_rotate_or_delete_evidence(self) -> None:
        script = (ROOT / "deploy" / "audit-retention-status.sh").read_text(encoding="utf-8")
        self.assertNotIn("--rotate-audit", script)
        self.assertNotIn("--sync-audit-worm", script)
        self.assertNotIn("unlink(", script)
        self.assertIn("rm -rf -- \"$TMP_DIR\"", script)


if __name__ == "__main__":
    unittest.main()
