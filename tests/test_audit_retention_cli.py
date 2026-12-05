from __future__ import annotations

import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path


class AuditRetentionCLITests(unittest.TestCase):
    def test_audit_retention_status_reports_no_changes(self) -> None:
        root = Path(__file__).parents[1]
        with tempfile.TemporaryDirectory() as directory:
            config = Path(directory) / "config.json"
            config.write_text(json.dumps({"state_path": str(Path(directory) / "state.json"), "audit_path": str(Path(directory) / "audit.jsonl")}), encoding="utf-8")
            result = subprocess.run([sys.executable, "-m", "serverroamer.cli", "--config", str(config), "--audit-retention-status"], cwd=root, env={**__import__("os").environ, "PYTHONPATH": str(root / "src"), "PYTHONDONTWRITEBYTECODE": "1"}, capture_output=True, text=True, check=False)
        self.assertEqual(result.returncode, 0)
        report = json.loads(result.stdout)
        self.assertTrue(report["audit_valid"])
        self.assertEqual(report["sealed_archive_count"], 0)
        self.assertFalse(report["evidence_deleted"])

    def test_rotation_cli_exposes_retention_limit(self) -> None:
        root = Path(__file__).parents[1]
        with tempfile.TemporaryDirectory() as directory:
            config = Path(directory) / "config.json"
            config.write_text(json.dumps({"state_path": str(Path(directory) / "state.json"), "audit_path": str(Path(directory) / "audit.jsonl")}), encoding="utf-8")
            result = subprocess.run([sys.executable, "-m", "serverroamer.cli", "--config", str(config), "--rotate-audit", "--retain-audit-archives", "21"], cwd=root, env={**__import__("os").environ, "PYTHONPATH": str(root / "src"), "PYTHONDONTWRITEBYTECODE": "1"}, capture_output=True, text=True, check=False)
        self.assertEqual(result.returncode, 2)
        self.assertIn("retain must be from 1 through 20", result.stderr)


if __name__ == "__main__":
    unittest.main()
