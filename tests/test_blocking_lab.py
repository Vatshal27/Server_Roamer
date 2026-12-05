from __future__ import annotations

import tempfile
import unittest
from pathlib import Path
from unittest import mock

from serverroamer.blocking_lab import build_lab_ruleset


class BlockingLabTests(unittest.TestCase):
    def test_synthetic_auth_requests_flow_through_log_collector_detector_and_plan(self) -> None:
        from serverroamer.blocking_docker_lab import build_synthetic_auth_attack_plan

        with tempfile.TemporaryDirectory() as directory:
            log_path = Path(directory) / "auth.log"
            evidence, alerts, plan = build_synthetic_auth_attack_plan(log_path, attempts=10)
            self.assertEqual(len(evidence), 10)
            self.assertEqual([alert.kind for alert in alerts], ["authentication_burst"])
            self.assertEqual([item.address for item in plan], ["8.8.8.8"])
            _, below_threshold_alerts, below_threshold_plan = build_synthetic_auth_attack_plan(
                log_path, attempts=9,
            )
        self.assertEqual(below_threshold_alerts, [])
        self.assertEqual(below_threshold_plan, ())

    def test_docker_lab_uses_synthetic_log_pipeline_and_exact_isolation_flags(self) -> None:
        from serverroamer.blocking_docker_lab import _worker

        source = Path(__import__("serverroamer.blocking_docker_lab", fromlist=["__file__"]).__file__).read_text(encoding="utf-8")
        self.assertIn("build_synthetic_auth_attack_plan", source)
        self.assertIn('"--network=none"', source)
        self.assertIn('"--cap-drop=ALL"', source)
        self.assertIn('"--cap-add=NET_ADMIN"', source)
        self.assertIn("_remove_owned_image", source)
        self.assertTrue(callable(_worker))

    def test_disposable_docker_blocking_lab_module_exists(self) -> None:
        from serverroamer.blocking_docker_lab import _remove_owned_image, build_docker_run_argv

        command = build_docker_run_argv("sha256:" + "a" * 64)
        self.assertIn("--network=none", command)
        self.assertIn("--read-only", command)
        self.assertIn("--cap-drop=ALL", command)
        self.assertIn("--cap-add=NET_ADMIN", command)
        self.assertIn("--security-opt=no-new-privileges", command)
        self.assertIn("--rm", command)
        self.assertNotIn("--privileged", command)
        self.assertNotIn("/var/run/docker.sock", command)
        self.assertNotIn("--network=host", command)
        with self.assertRaises(ValueError):
            build_docker_run_argv("not-a-digest")

        with mock.patch("serverroamer.blocking_docker_lab.subprocess.run") as run:
            run.side_effect = (
                mock.Mock(returncode=1, stdout="", stderr="not found"),
            )
            _remove_owned_image("docker", "sha256:" + "a" * 64)
        self.assertEqual(run.call_count, 1)

    def test_docker_smoke_timeout_is_bounded(self) -> None:
        from serverroamer.blocking_docker_lab import run_docker_blocking_smoke

        for value in (True, 1, 601):
            with self.subTest(value=value), self.assertRaises(ValueError):
                run_docker_blocking_smoke(timeout_seconds=value)

    def test_adapter_ruleset_rewrite_preserves_table_declaration_and_owner_marker(self) -> None:
        from serverroamer.blocking_docker_lab import run_lab_nft

        captured: list[str] = []
        with mock.patch("serverroamer.blocking_docker_lab._run", return_value=mock.Mock(returncode=0, stdout="", stderr="")) as run:
            run_lab_nft(
                "/usr/sbin/nft", ["/usr/sbin/nft", "-f", "-"],
                {"input_text": 'table inet serverroamer { comment "Managed by ServerRoamer"; }'},
                captured,
            )
        rendered = run.call_args.kwargs["input_text"]
        self.assertIn('table inet serverroamer_lab_adapter { comment "Managed by ServerRoamer";', rendered)
        self.assertEqual(captured, [rendered])

    def test_adapter_owned_table_cleanup_targets_and_verifies_lab_table_only(self) -> None:
        from serverroamer.blocking_docker_lab import remove_production_table_from_lab

        owned = 'table inet serverroamer_lab_adapter { comment "Managed by ServerRoamer"; }'
        absent = mock.Mock(returncode=1, stdout="", stderr="No such file or directory")
        with mock.patch("serverroamer.blocking_docker_lab._run", side_effect=[
            mock.Mock(returncode=0, stdout=owned, stderr=""),
            mock.Mock(returncode=0, stdout="", stderr=""),
            absent,
        ]) as run:
            self.assertTrue(remove_production_table_from_lab(
                "/usr/sbin/nft", ['table inet serverroamer_lab_adapter { comment "Managed by ServerRoamer"; }'],
            ))
        self.assertEqual(run.call_args_list[0].args[0], ["/usr/sbin/nft", "list", "table", "inet", "serverroamer_lab_adapter"])
        self.assertEqual(run.call_args_list[1].args[0], ["/usr/sbin/nft", "delete", "table", "inet", "serverroamer_lab_adapter"])
        self.assertEqual(run.call_count, 3)

    def test_adapter_owned_table_cleanup_refuses_unmarked_lab_table(self) -> None:
        from serverroamer.blocking_docker_lab import remove_production_table_from_lab

        with mock.patch(
            "serverroamer.blocking_docker_lab._run",
            return_value=mock.Mock(returncode=0, stdout="table inet serverroamer_lab_adapter { }", stderr=""),
        ) as run, self.assertRaisesRegex(RuntimeError, "unowned"):
            remove_production_table_from_lab(
                "/usr/sbin/nft", ['table inet serverroamer_lab_adapter { comment "Managed by ServerRoamer"; }'],
            )
        run.assert_called_once()

    def test_ruleset_is_confined_to_test_table_loopback_and_ttl_set(self) -> None:
        ruleset = build_lab_ruleset()
        self.assertIn('table inet serverroamer_lab { comment "ServerRoamer isolated lab only";', ruleset)
        self.assertIn("type filter hook input priority -10; policy accept", ruleset)
        self.assertIn("lab_management_v4", ruleset)

        self.assertIn("ip saddr @lab_block_v4 drop", ruleset)
        self.assertNotIn("flush ruleset", ruleset)
        self.assertNotIn("policy drop", ruleset)
        self.assertNotIn("table inet serverroamer {", ruleset)

    def test_lab_command_is_isolated_in_its_own_network_namespace(self) -> None:
        from serverroamer.blocking_lab import build_unshare_command

        command = build_unshare_command()
        self.assertEqual(command[0], "/usr/bin/unshare")
        self.assertIn("--net", command)
        self.assertIn("--user", command)
        self.assertIn("--map-root-user", command)
        self.assertIn("--worker", command)

    def test_smoke_timeout_is_bounded(self) -> None:
        from serverroamer.blocking_lab import run_namespace_blocking_smoke

        for value in (True, 1, 91):
            with self.subTest(value=value), self.assertRaises(ValueError):
                run_namespace_blocking_smoke(timeout_seconds=value)


if __name__ == "__main__":
    unittest.main()
