from __future__ import annotations

import unittest
from pathlib import Path

ROOT = Path(__file__).parents[1]


class UpdatePreflightTests(unittest.TestCase):
    def test_update_preflight_stages_source_for_private_service_user(self) -> None:
        script = (ROOT / "deploy" / "update-serverroamer.sh").read_text(encoding="utf-8")
        self.assertIn('PREFLIGHT_DIR=$(mktemp -d /run/serverroamer-update.', script)
        self.assertIn('install -o root -g "$SERVICE_GROUP" -m 0640', script)
        self.assertIn('runuser -u "$SERVICE_USER"', script)
        self.assertIn("--verify-audit", script)
        self.assertIn("trap 'rm -rf -- \"$PREFLIGHT_DIR\"' EXIT", script)

    def test_update_preflight_guard_aborts_when_audit_is_at_capacity(self) -> None:
        script = (ROOT / "deploy" / "update-serverroamer.sh").read_text(encoding="utf-8")
        guard = script.index("if not enable_rolling_audit and audit_size >= int(limit * 0.9):")
        mutation = script.index('install -d -o root -g root -m 0700 "$BACKUP_DIR"')
        self.assertLess(guard, mutation)
        self.assertIn('raise SystemExit(1)', script[:mutation])
        self.assertIn("do not truncate or delete", script[:mutation])

    def test_update_preflight_aborts_near_capacity_under_either_policy(self) -> None:
        script = (ROOT / "deploy" / "update-serverroamer.sh").read_text(encoding="utf-8")
        self.assertIn("if not enable_rolling_audit and audit_size >= int(limit * 0.9):", script)
        self.assertIn('config["audit_retention_policy"] = "rolling_delete_oldest"', script)
        self.assertIn('"max_audit_bytes"] = 10_000_000', script)


if __name__ == "__main__":
    unittest.main()
