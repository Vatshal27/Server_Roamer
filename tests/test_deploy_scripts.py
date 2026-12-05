from __future__ import annotations

import unittest
from pathlib import Path

ROOT = Path(__file__).parents[1]


class DeploymentScriptTests(unittest.TestCase):
    def test_remote_worm_bucket_denies_insecure_transport(self) -> None:
        import yaml

        template = yaml.load((ROOT / "deploy" / "remote-worm-bucket.yaml").read_text(encoding="utf-8"), Loader=yaml.BaseLoader)
        bucket_policy = next(
            resource["Properties"]["PolicyDocument"]["Statement"]
            for resource in template["Resources"].values()
            if resource["Type"] in {"AWS::S3::BucketPolicy", "AWS::S3::Bucket"}
            and "PolicyDocument" in resource["Properties"]
        )
        deny_tls = next(statement for statement in bucket_policy if statement.get("Sid") == "DenyInsecureTransport")
        self.assertEqual(deny_tls["Effect"], "Deny")
        self.assertEqual(deny_tls["Principal"], "*")
        self.assertEqual(deny_tls["Action"], "s3:*")
        self.assertEqual(deny_tls["Condition"]["Bool"]["aws:SecureTransport"], "false")
        self.assertCountEqual(deny_tls["Resource"], [
            "ServerRoamerAuditBucket.Arn",
            "${ServerRoamerAuditBucket.Arn}/*",
        ])

    def test_updater_preflights_runtime_config_and_audit_before_install_writes(self) -> None:
        updater = (ROOT / "deploy" / "update-serverroamer.sh").read_text(encoding="utf-8")
        first_install = updater.index('install -d -o root -g root -m 0700 "$BACKUP_DIR"')
        config_preflight = updater.index('python3 - "$CONFIG" "$AUDIT_PATH"')
        audit_preflight = updater.index("--verify-audit")
        self.assertLess(config_preflight, first_install)
        self.assertLess(audit_preflight, first_install)

    def test_updater_preserves_and_validates_existing_config_before_any_mutation(self) -> None:
        updater = (ROOT / "deploy" / "update-serverroamer.sh").read_text(encoding="utf-8")
        config_preflight = updater.index("load_config(config_path)")
        backup_creation = updater.index('install -d -o root -g root -m 0700 "$BACKUP_DIR"')
        config_write = updater.index("os.replace(tmp, config_path)")
        self.assertLess(config_preflight, backup_creation)
        self.assertGreater(config_write, backup_creation)

    def test_updater_keeps_existing_operator_dependency_scan_path(self) -> None:
        updater = (ROOT / "deploy" / "update-serverroamer.sh").read_text(encoding="utf-8")
        self.assertIn('scan.setdefault("interval_hours", 24)', updater)
        self.assertIn('scan.setdefault("max_packages", 5000)', updater)
        self.assertNotIn('scan["dependency_requirements"] =', updater)

    def test_updater_handles_existing_acl_hook_without_silencing_setfacl(self) -> None:
        updater = (ROOT / "deploy" / "update-serverroamer.sh").read_text(encoding="utf-8")
        self.assertIn("if [ -f \"$LOGROTATE\" ]", updater)
        self.assertIn("serverroamer log ACL", updater)
        self.assertNotIn("/var/log/auth.log 2>/dev/null || true", updater)
        self.assertIn("Existing rsyslog ACL hook present; left unchanged.", updater)
        self.assertIn("if hook not in text", updater)

    def test_updater_restarts_only_named_serverroamer_service_and_timer(self) -> None:
        updater = (ROOT / "deploy" / "update-serverroamer.sh").read_text(encoding="utf-8")
        self.assertIn("systemctl restart serverroamer.service", updater)
        self.assertIn("systemctl enable --now serverroamer-security-scan.timer", updater)
        self.assertIn("systemctl enable serverroamer-firewall-rollback.service", updater)
        self.assertIn("systemctl start serverroamer-firewall-rollback.service", updater)
        self.assertIn("systemctl is-active --quiet serverroamer-firewall-rollback.service", updater)
        self.assertNotIn("systemctl restart networking", updater)
        self.assertNotIn("nft ", updater)

    def test_local_blocking_lab_isolated_and_never_targets_host_table(self) -> None:
        lab = (ROOT / "src/serverroamer/blocking_lab.py").read_text(encoding="utf-8")
        self.assertIn('"--user", "--map-root-user", "--net"', lab)
        self.assertIn('f\'table inet {_LAB_TABLE}', lab)
        self.assertNotIn('"serverroamer"], input_text', lab)
        self.assertIn('"delete", "table", "inet", _LAB_TABLE', lab)

    def test_updater_checks_audit_with_service_identity_before_mutating_installation(self) -> None:
        updater = (ROOT / "deploy" / "update-serverroamer.sh").read_text(encoding="utf-8")
        audit_verify = updater.index('runuser -u "$SERVICE_USER"')
        backup_create = updater.index('install -d -o root -g root -m 0700 "$BACKUP_DIR"')
        self.assertLess(audit_verify, backup_create)
        self.assertIn("--verify-audit", updater)
        self.assertIn('PREFLIGHT_DIR=$(mktemp -d /run/serverroamer-update.', updater)

    def test_updater_refuses_source_state_paths_that_differ_from_systemd_paths(self) -> None:
        updater = (ROOT / "deploy" / "update-serverroamer.sh").read_text(encoding="utf-8")
        self.assertIn('config["state_path"] = "/var/lib/serverroamer/state.json"', updater)
        self.assertIn('config["audit_path"] = "/var/lib/serverroamer/audit.jsonl"', updater)
        self.assertIn('candidate.state_path != expected_state', updater)
        self.assertIn('candidate.audit_path != expected_audit', updater)
        self.assertIn("audit_retention_acknowledge_data_loss", updater)
        self.assertIn("Updater refuses a rolling audit policy without --enable-rolling-audit", updater)


    def test_updater_enables_rolling_retention_only_with_explicit_flag_and_ten_megabyte_cap(self) -> None:
        updater = (ROOT / "deploy" / "update-serverroamer.sh").read_text(encoding="utf-8")
        self.assertIn("--enable-rolling-audit", updater)
        self.assertIn('config["audit_retention_policy"] = "rolling_delete_oldest"', updater)
        self.assertIn('config["audit_retention_policy"] = "rolling_delete_oldest"', updater)
        self.assertIn('config["audit_retention_acknowledge_data_loss"] = True', updater)
        self.assertIn('config["max_audit_bytes"] = 10_000_000', updater)
        self.assertIn("Accepted loss of local audit history is required for rolling retention.", updater)

    def test_updater_configures_rolling_only_after_explicit_cli_ack(self) -> None:
        updater = (ROOT / "deploy" / "update-serverroamer.sh").read_text(encoding="utf-8")
        prompt = updater.index('Type exactly ENABLE ROLLING AUDIT to continue')
        enable_flag = updater.index('ENABLE_ROLLING_AUDIT=1')
        config_write = updater.index('config["audit_retention_policy"] = "rolling_delete_oldest"')
        self.assertLess(prompt, enable_flag)
        self.assertLess(enable_flag, config_write)
        self.assertIn('config["audit_retention_acknowledge_data_loss"] = True', updater)
        self.assertIn('config["max_audit_bytes"] = 10_000_000', updater)

    def test_updater_validates_candidate_config_before_replacing_live_config(self) -> None:
        updater = (ROOT / "deploy" / "update-serverroamer.sh").read_text(encoding="utf-8")
        candidate_validation = updater.index("load_config(tmp)")
        config_replace = updater.index("os.replace(tmp, config_path)")
        self.assertLess(candidate_validation, config_replace)

    def test_updater_logs_successful_completion_marker_before_final_journal_tail(self) -> None:
        updater = (ROOT / "deploy" / "update-serverroamer.sh").read_text(encoding="utf-8")
        marker = updater.index('printf \'UPDATE_COMPLETE backup=%s\\n\' "$BACKUP_DIR"')
        final_status = updater.index('systemctl --no-pager --full status serverroamer.service serverroamer-firewall-rollback.service serverroamer-security-scan.timer')
        self.assertLess(marker, final_status)


    def test_updater_has_audit_capacity_preflight_and_does_not_reset_dependency_scan_path(self) -> None:
        updater = (ROOT / "deploy" / "update-serverroamer.sh").read_text(encoding="utf-8")
        self.assertIn("if not enable_rolling_audit and audit_size >= int(limit * 0.9):", updater)
        self.assertEqual(updater.count("dependency_requirements"), 0)

    def test_updater_verifies_service_active_before_and_after_optional_scan(self) -> None:
        updater = (ROOT / "deploy" / "update-serverroamer.sh").read_text(encoding="utf-8")
        restart = updater.index("systemctl restart serverroamer.service")
        scan_start = updater.index("systemctl start serverroamer-security-scan.service")
        completion = updater.index("UPDATE_COMPLETE backup=")
        active_checks = [i for i in range(len(updater)) if updater.startswith("systemctl is-active --quiet serverroamer.service", i)]
        self.assertEqual(len(active_checks), 2)
        self.assertLess(restart, active_checks[0])
        self.assertLess(active_checks[0], scan_start)
        self.assertLess(scan_start, active_checks[1])
        self.assertLess(active_checks[1], completion)

    def test_logrotate_acl_hook_fails_visibly_if_acl_restore_fails(self) -> None:
        updater = (ROOT / "deploy" / "update-serverroamer.sh").read_text(encoding="utf-8")
        acl_hook = next(line.strip() for line in updater.splitlines() if "/usr/bin/setfacl -m u:serverroamer:r /var/log/auth.log" in line)
        self.assertNotIn("2>/dev/null", acl_hook)
        self.assertNotIn("|| true", acl_hook)


if __name__ == "__main__":
    unittest.main()
