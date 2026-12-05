from __future__ import annotations

import io
import json
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

from serverroamer.security_scan import _run, collect_host_vulnerability_inventory, collect_security_update_status


class SecurityUpdateInventoryTests(unittest.TestCase):
    def test_reports_apt_and_esm_pending_update_counts_without_claiming_cve_verdict(self) -> None:
        apt = subprocess.CompletedProcess(args=[], returncode=0, stdout=b"", stderr=b"9;2\n")
        pro = subprocess.CompletedProcess(args=[], returncode=0, stdout=b'{"summary":{"num_esm_apps_updates":38}}', stderr=b"")
        with mock.patch("serverroamer.security_scan.platform.freedesktop_os_release", return_value={"ID": "ubuntu", "VERSION_ID": "24.04"}), mock.patch("serverroamer.security_scan.Path.is_file", return_value=True), mock.patch("serverroamer.security_scan._run", side_effect=[apt, pro]) as runner:
            event = collect_security_update_status()[0]
        self.assertEqual(runner.call_args_list[1].args[0], ["/usr/bin/pro", "security-status", "--format", "json"])
        self.assertEqual(event.attributes["esm_status"], "available")
        self.assertEqual(event.kind, "security_update_status")
        self.assertEqual(event.attributes["available_updates"], 9)
        self.assertEqual(event.attributes["available_standard_security_updates"], 2)
        self.assertEqual(event.attributes["pending_esm_apps_updates"], 38)
        self.assertEqual(event.attributes["interpretation"], "distro_update_counts_not_a_complete_cve_inventory")
        self.assertEqual(event.attributes["action"], "alert_only")

    def test_marks_unavailable_scanner_degraded_instead_of_reporting_zero(self) -> None:
        with mock.patch("serverroamer.security_scan.platform.freedesktop_os_release", return_value={"ID": "ubuntu", "VERSION_ID": "24.04"}), mock.patch("serverroamer.security_scan.Path.is_file", return_value=True), mock.patch("serverroamer.security_scan._run", side_effect=FileNotFoundError):
            event = collect_security_update_status()[0]
        self.assertEqual(event.kind, "collector_unavailable")
        self.assertEqual(event.attributes["source"], "os_security_updates")

    def test_rejects_malformed_and_oversized_output(self) -> None:
        for output in (b"nine;zero", b"1;0\n" + b" " * 5000):
            malformed = subprocess.CompletedProcess(args=[], returncode=0, stdout=b"unexpected stdout" if output.startswith(b"nine") else b"", stderr=output)
            with mock.patch("serverroamer.security_scan.platform.freedesktop_os_release", return_value={"ID": "debian", "VERSION_ID": "12"}), mock.patch("serverroamer.security_scan.Path.is_file", return_value=True), mock.patch("serverroamer.security_scan._run", return_value=malformed):
                event = collect_security_update_status()[0]
            self.assertEqual(event.kind, "collector_unavailable")

    def test_application_dependency_scan_is_explicitly_not_installed_and_never_runs_pip_audit(self) -> None:
        from serverroamer.security_scan import collect_application_vulnerability_inventory

        with mock.patch("serverroamer.security_scan.shutil.which", return_value=None), mock.patch("serverroamer.security_scan.subprocess.run") as run:
            events = collect_application_vulnerability_inventory(Path("/tmp/requirements.txt"))
        self.assertEqual(events[0].kind, "collector_unavailable")
        self.assertEqual(events[0].attributes["reason"], "dependency_scanner_missing")
        run.assert_not_called()

    def test_application_dependency_scan_cli_audits_explicit_file(self) -> None:
        from serverroamer.cli import main

        completed = subprocess.CompletedProcess(args=[], returncode=0, stdout=b'{"dependencies": []}', stderr=b"")
        with tempfile.TemporaryDirectory() as directory:
            requirements = Path(directory) / "requirements.txt"
            requirements.write_text("demo-lib==1.0\n", encoding="utf-8")
            output = io.StringIO()
            with mock.patch.object(sys, "argv", ["serverroamer", "--config", str(Path(__file__).parents[1] / "config.example.json"), "--audit-dependencies", str(requirements)]), mock.patch("serverroamer.security_scan.shutil.which", return_value="/usr/bin/pip-audit"), mock.patch("serverroamer.security_scan._run") as run, mock.patch.object(sys, "stdout", output):
                run.return_value = completed
                self.assertEqual(main(), 0)
        report = json.loads(output.getvalue())
        self.assertIn("application_dependency_scan_complete", {event["kind"] for event in report["events"]})

    def test_application_dependency_scan_returns_bounded_pip_audit_findings(self) -> None:
        from serverroamer.security_scan import collect_application_vulnerability_inventory

        payload = {"dependencies": [{"name": "demo-lib", "version": "1.0", "vulns": [{"id": "GHSA-xxxx-yyyy-zzzz", "fix_versions": ["1.1"]}]}]}
        completed = subprocess.CompletedProcess(args=[], returncode=1, stdout=json.dumps(payload).encode(), stderr=b"")
        with tempfile.TemporaryDirectory() as directory:
            requirements = Path(directory) / "requirements.txt"
            requirements.write_text("demo-lib==1.0\n", encoding="utf-8")
            with mock.patch("serverroamer.security_scan.shutil.which", return_value="/usr/bin/pip-audit"), mock.patch("serverroamer.security_scan._run") as run:
                run.return_value = completed
                events = collect_application_vulnerability_inventory(requirements)
        self.assertEqual(events[0].kind, "application_dependency_vulnerability")
        self.assertEqual(events[0].attributes["package"], "demo-lib")
        self.assertEqual(events[0].attributes["vulnerability_id"], "GHSA-xxxx-yyyy-zzzz")
        self.assertNotIn(str(requirements), str(events[0].to_dict()))
        audit_payload = run.call_args.args[0]
        self.assertEqual(audit_payload[1:4], ["--format", "json", "--no-deps"])
        self.assertEqual(audit_payload[4], "--requirement")
        self.assertEqual(len(audit_payload), 6)
        run.assert_called_once()

    def test_rejects_unsupported_platform(self) -> None:
        with mock.patch("serverroamer.security_scan.platform.freedesktop_os_release", return_value={"ID": "fedora", "VERSION_ID": "40"}):
            event = collect_security_update_status()[0]
        self.assertEqual(event.kind, "collector_unavailable")
        self.assertEqual(event.attributes["source"], "os_security_updates")

    def test_invalid_timeout_rejected_before_launch(self) -> None:
        with self.assertRaises(ValueError):
            collect_security_update_status(timeout_seconds=30)

    def test_bounded_runner_captures_both_channels(self) -> None:
        result = _run([sys.executable, "-c", "import sys; print('out'); print('err', file=sys.stderr)"], 2)
        self.assertEqual(result.returncode, 0)
        self.assertEqual(result.stdout, b"out\n")
        self.assertEqual(result.stderr, b"err\n")

    def test_pro_runner_accepts_only_allowlisted_environment_overrides(self) -> None:
        result = _run(["/usr/bin/pro", "security-status", "--format", "json"], 2, env_overrides={"UA_DATA_DIR": "/var/lib/ubuntu-advantage", "HOME": "/root", "LD_PRELOAD": "/tmp/evil.so"})
        self.assertEqual(result.returncode, 127)
        self.assertIn(b"root-oriented", result.stderr)


    def test_bounded_runner_times_out_after_child_writes_partial_output(self) -> None:
        started = time.monotonic()
        with self.assertRaises(subprocess.TimeoutExpired):
            _run([sys.executable, "-c", "import sys,time; sys.stdout.write('x'); sys.stdout.flush(); time.sleep(3)"], 0.1)
        self.assertLess(time.monotonic() - started, 1.0)

    def test_bounded_runner_times_out_and_kills_process(self) -> None:
        with self.assertRaises(subprocess.TimeoutExpired):
            _run([sys.executable, "-c", "import time; time.sleep(2)"], 0.1)

    def test_bounded_runner_kills_process_on_output_overflow(self) -> None:
        with self.assertRaisesRegex(ValueError, "byte limit"):
            _run([sys.executable, "-c", "print('x' * 40000)"] , 2)

    def test_reports_ubuntu_package_support_counts_without_cve_claim(self) -> None:
        report = {"summary": {"num_installed_packages": 2705, "num_universe_packages": 584, "num_third_party_packages": 19, "num_unknown_packages": 6, "num_esm_apps_updates": 38, "reboot_required": "no", "ua": {"attached": False}}}
        result = subprocess.CompletedProcess(args=[], returncode=0, stdout=json.dumps(report).encode(), stderr=b"")
        with mock.patch("serverroamer.security_scan.platform.freedesktop_os_release", return_value={"ID": "ubuntu"}), mock.patch("serverroamer.security_scan.Path.is_file", return_value=True), mock.patch("serverroamer.security_scan._run", return_value=result):
            event = collect_host_vulnerability_inventory()[0]
        self.assertEqual(event.kind, "host_package_support_inventory")
        self.assertEqual(event.attributes["num_unknown_packages"], 6)
        self.assertFalse(event.attributes["ubuntu_pro_attached"])
        self.assertEqual(event.attributes["interpretation"], "package_support_counts_only")

    def test_esm_status_uses_ubuntu_security_status_text_fallback(self) -> None:
        apt = subprocess.CompletedProcess(args=[], returncode=0, stdout=b"", stderr=b"9;0")
        fallback = subprocess.CompletedProcess(args=[], returncode=0, stdout=b"Ubuntu Pro with 'esm-apps' enabled provides security updates for\nUniverse/Multiverse packages until 2034. There are 38 pending security updates.\n", stderr=b"")
        with mock.patch("serverroamer.security_scan.platform.freedesktop_os_release", return_value={"ID": "ubuntu", "VERSION_ID": "24.04"}), mock.patch("serverroamer.security_scan._run", side_effect=[apt, FileNotFoundError, fallback]):
            event = collect_security_update_status()[0]
        self.assertEqual(event.kind, "security_update_status")
        self.assertEqual(event.attributes["pending_esm_apps_updates"], 38)
        self.assertEqual(event.attributes["esm_status"], "available_text_fallback")
        self.assertEqual(event.attributes["inventory_status"], "complete")

    def test_cli_runs_esm_json_even_if_text_fallback_binary_missing(self) -> None:
        apt = subprocess.CompletedProcess(args=[], returncode=0, stdout=b"", stderr=b"9;0")
        pro = subprocess.CompletedProcess(args=[], returncode=0, stdout=b'{"summary":{"num_esm_apps_updates":38}}', stderr=b"")
        with mock.patch("serverroamer.security_scan.platform.freedesktop_os_release", return_value={"ID": "ubuntu", "VERSION_ID": "24.04"}), mock.patch("serverroamer.security_scan.Path.is_file", return_value=True), mock.patch("serverroamer.security_scan._run", side_effect=[apt, pro]):
            event = collect_security_update_status()[0]
        self.assertEqual(event.attributes["esm_status"], "available")
        self.assertEqual(event.attributes["pending_esm_apps_updates"], 38)

    def test_esm_status_partial_results_are_explicit_but_return_success(self) -> None:
        import io
        import sys
        from pathlib import Path
        from unittest.mock import patch

        from serverroamer.cli import main

        with patch.object(sys, "argv", ["serverroamer", "--config", str(Path(__file__).parents[1] / "config.example.json"), "--security-status"]), patch("serverroamer.cli.collect_security_update_status", return_value=[__import__("serverroamer.models", fromlist=["SecurityEvent"]).SecurityEvent.create(source="os", kind="security_update_status", severity="medium", message="partial", attributes={"inventory_status": "partial"})]), patch.object(sys, "stdout", new_callable=io.StringIO) as output:
            self.assertEqual(main(), 0)
        self.assertEqual(json.loads(output.getvalue())["status"], "partial")


if __name__ == "__main__":
    unittest.main()
