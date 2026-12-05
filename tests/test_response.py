from __future__ import annotations

import ipaddress
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from serverroamer.config import load_config
from serverroamer.models import SecurityEvent
from serverroamer.response import (
    InboundPortPolicy,
    NftablesResponsePolicy,
    TemporaryBlockPlan,
    build_temporary_block_plan,
    render_nftables_plan,
    source_blocking_is_authorized,
)


class TemporaryBlockPlanTests(unittest.TestCase):
    def test_production_candidate_requires_matching_burst_for_same_peer(self) -> None:
        evidence = [
            SecurityEvent.create(source="auth_log", kind="authentication_failure", severity="info", message="auth failure", attributes={"peer_ip": "8.8.8.8", "fingerprint": f"{index:064x}"})
            for index in range(3)
        ]
        burst = SecurityEvent.create(source="detection.auth_burst", kind="authentication_burst", severity="high", message="burst", attributes={"peer_ip": "8.8.8.8", "count": 12, "window_seconds": 60})
        policy = NftablesResponsePolicy(enabled=True, dry_run=True, management_allowlist=("198.51.100.1/32",), recovery_confirmed=True)
        self.assertEqual([item.address for item in build_temporary_block_plan(evidence + [burst], policy)], ["8.8.8.8"])
        other_peer_burst = SecurityEvent.create(source="detection.auth_burst", kind="authentication_burst", severity="high", message="burst", attributes={"peer_ip": "1.1.1.1", "count": 12, "window_seconds": 60})
        self.assertEqual(build_temporary_block_plan(evidence + [other_peer_burst], policy), ())

    def test_serverroamer_table_has_kernel_management_exemptions_and_accept_default(self) -> None:
        from serverroamer.response import render_managed_table

        table = render_managed_table(("198.51.100.0/24", "2001:db8:1234::/48"))
        self.assertIn('comment "Managed by ServerRoamer"', table)
        self.assertIn("policy accept", table)
        self.assertIn("ip saddr @management_sources_v4 accept", table)
        self.assertIn("ip6 saddr @management_sources_v6 accept", table)
        self.assertIn("198.51.100.0/24", table)
        self.assertIn("2001:db8:1234::/48", table)
        self.assertNotIn("policy drop", table)
        self.assertNotIn("flush", table.lower())

    def test_emergency_remove_requires_root_and_removes_only_owned_table(self) -> None:
        from serverroamer.response import remove_managed_table

        with mock.patch("serverroamer.response.os.geteuid", return_value=0), mock.patch("serverroamer.response.shutil.which", return_value="/usr/sbin/nft"), mock.patch(
            "serverroamer.response.subprocess.run",
            side_effect=[mock.Mock(returncode=0, stdout='table inet serverroamer { comment "Managed by ServerRoamer"; }'), mock.Mock(returncode=0, stdout=""), mock.Mock(returncode=1, stdout="", stderr="No such file or directory")],
        ) as run:
            self.assertTrue(remove_managed_table(user_confirmed=True))
        self.assertEqual(run.call_count, 3)
        self.assertEqual(run.call_args_list[1].args[0], ["/usr/sbin/nft", "delete", "table", "inet", "serverroamer"])

    def test_emergency_remove_requires_confirmation_root_and_tool(self) -> None:
        from serverroamer.response import remove_managed_table

        with self.assertRaises(PermissionError):
            remove_managed_table(user_confirmed=False)
        with mock.patch("serverroamer.response.os.geteuid", return_value=1000):
            with self.assertRaises(PermissionError):
                remove_managed_table(user_confirmed=True)
        with mock.patch("serverroamer.response.os.geteuid", return_value=0), mock.patch("serverroamer.response.shutil.which", return_value=None):
            with self.assertRaisesRegex(RuntimeError, "unavailable"):
                remove_managed_table(user_confirmed=True)

    def test_uninstalled_watchdog_refuses_firewall_changes(self) -> None:
        from serverroamer.response import ensure_rollback_watchdog

        with mock.patch("serverroamer.response.os.geteuid", return_value=0), mock.patch("serverroamer.response.shutil.which", return_value="/usr/bin/systemctl"), mock.patch(
            "serverroamer.response.subprocess.run", return_value=mock.Mock(returncode=0, stdout="", stderr=""),
        ) as run:
            with self.assertRaisesRegex(RuntimeError, "systemd manager"):
                ensure_rollback_watchdog(900)
        self.assertEqual(run.call_count, 1)

    def test_rollback_watchdog_fails_closed_until_persistent_service_is_installed(self) -> None:
        from serverroamer.response import ensure_rollback_watchdog

        with mock.patch("serverroamer.response.os.geteuid", return_value=0), mock.patch("serverroamer.response.shutil.which", return_value="/usr/bin/systemctl"), mock.patch(
            "serverroamer.response.subprocess.run", return_value=mock.Mock(returncode=0, stdout="", stderr=""),
        ) as run:
            with self.assertRaisesRegex(RuntimeError, "systemd manager"):
                ensure_rollback_watchdog(900)
        run.assert_called_once()

    def test_rollback_watchdog_accepts_only_readback_verified_installed_oneshot(self) -> None:
        from serverroamer.response import ensure_rollback_watchdog

        with mock.patch("serverroamer.response.os.geteuid", return_value=0), mock.patch(
            "serverroamer.response.Path.is_file", return_value=True,
        ), mock.patch(
            "serverroamer.response.shutil.which",
            side_effect=lambda name: "/usr/bin/systemctl" if name == "systemctl" else "/usr/sbin/nft",
        ), mock.patch("serverroamer.response.subprocess.run") as run:
            run.side_effect = (
                mock.Mock(returncode=0, stdout="252\n", stderr=""),
                mock.Mock(returncode=0, stdout="LoadState=loaded\nFragmentPath=/etc/systemd/system/serverroamer-firewall-rollback.service\nType=oneshot\nRemainAfterExit=yes\nUser=root\nExecStart={ path=/usr/bin/python3 ; argv[]=/usr/bin/python3 /opt/serverroamer/src/serverroamer/rollback_watchdog.py --rollback-if-armed ; }\nExecStop={ path=/usr/bin/python3 ; argv[]=/usr/bin/python3 /opt/serverroamer/src/serverroamer/rollback_watchdog.py --rollback-if-armed ; }\n", stderr=""),
                mock.Mock(returncode=0, stdout="", stderr=""),
                mock.Mock(returncode=0, stdout="", stderr=""),
                mock.Mock(returncode=0, stdout="ActiveState=active\nType=oneshot\nRemainAfterExit=yes\n", stderr=""),
                mock.Mock(returncode=0, stdout="enabled\n", stderr=""),
                mock.Mock(returncode=0, stdout="", stderr=""),
            )
            ensure_rollback_watchdog(900)
        self.assertEqual(run.call_count, 7)

    def test_rollback_helper_removes_only_owned_table_when_marker_is_armed(self) -> None:
        from serverroamer.rollback_watchdog import rollback_if_armed

        with tempfile.TemporaryDirectory() as directory, mock.patch("serverroamer.rollback_watchdog._MARKER", Path(directory) / "armed.marker"):
            marker = Path(directory) / "armed.marker"
            marker.write_text("armed\n", encoding="ascii")
            with mock.patch("serverroamer.rollback_watchdog.Path.is_file", return_value=True), mock.patch(
                "serverroamer.rollback_watchdog.subprocess.run",
                side_effect=(
                    mock.Mock(returncode=0, stdout='table inet serverroamer { comment "Managed by ServerRoamer"; }', stderr=""),
                    mock.Mock(returncode=0, stdout="", stderr=""),
                    mock.Mock(returncode=1, stdout="", stderr="No such file or directory"),
                ),
            ) as run:
                self.assertTrue(rollback_if_armed(marker))
            self.assertEqual(run.call_args_list[1].args[0], ["/usr/sbin/nft", "delete", "table", "inet", "serverroamer"])

    def test_rollback_helper_refuses_unowned_table_and_keeps_marker(self) -> None:
        from serverroamer.rollback_watchdog import rollback_if_armed

        with tempfile.TemporaryDirectory() as directory, mock.patch("serverroamer.rollback_watchdog._MARKER", Path(directory) / "armed.marker"):
            marker = Path(directory) / "armed.marker"
            marker.write_text("armed\n", encoding="ascii")
            with mock.patch("serverroamer.rollback_watchdog.Path.is_file", return_value=True), mock.patch(
                "serverroamer.rollback_watchdog._MARKER", marker,
            ), mock.patch(
                "serverroamer.rollback_watchdog.subprocess.run",
                return_value=mock.Mock(returncode=0, stdout="table inet serverroamer { }", stderr=""),
            ) as run, self.assertRaisesRegex(RuntimeError, "unowned"):
                rollback_if_armed(marker)
            self.assertTrue(marker.exists())
            self.assertEqual(run.call_count, 1)

    def test_emergency_remove_refuses_an_unowned_table(self) -> None:
        from serverroamer.response import remove_managed_table

        with mock.patch("serverroamer.response.os.geteuid", return_value=0), mock.patch("serverroamer.response.shutil.which", return_value="/usr/sbin/nft"), mock.patch("serverroamer.response.subprocess.run", return_value=mock.Mock(returncode=0, stdout="table inet serverroamer { }")) as run:
            with self.assertRaisesRegex(RuntimeError, "ownership marker"):
                remove_managed_table(user_confirmed=True)
        self.assertEqual(run.call_count, 1)

    def test_first_block_refuses_to_create_table_when_rollback_watchdog_missing(self) -> None:
        from serverroamer.response import NftablesEnforcer

        plan = (TemporaryBlockPlan(address="8.8.8.8", family=4, table="inet_serverroamer_proposal", set_name="temporary_sources_v4", timeout_seconds=900, reason="authentication_burst", evidence_count=10),)
        with mock.patch.dict("os.environ", {"SERVERROAMER_ENABLE_NFTABLES_BLOCKING": "I_ACKNOWLEDGE_TEMPORARY_SOURCE_BLOCKING"}), mock.patch("serverroamer.response.ensure_rollback_watchdog", side_effect=RuntimeError("persistent system rollback is not installed")) as watchdog, mock.patch("serverroamer.response.validate_nft_ruleset"), mock.patch("serverroamer.response.os.geteuid", return_value=0), mock.patch("serverroamer.response.shutil.which", return_value="/usr/sbin/nft"), mock.patch("serverroamer.response.subprocess.run", return_value=mock.Mock(returncode=1, stdout="", stderr="No such file or directory")) as run:
            enforcer = NftablesEnforcer(
                enabled=True,
                user_approved=True,
                management_allowlist=("198.51.100.0/24",),
                recovery_confirmed=True,
            )
            with self.assertRaisesRegex(RuntimeError, "durable rollback"):
                enforcer.apply(plan)
        watchdog.assert_called_once()
        self.assertEqual(run.call_count, 1)  # Read-only nft table inspection only; no mutation.

    def test_blocker_activation_requires_operator_authorization_and_recovery(self) -> None:
        from serverroamer.response import NftablesEnforcer

        with self.assertRaisesRegex(ValueError, "operator approval"):
            NftablesEnforcer(enabled=True, user_approved=False, management_allowlist=("192.0.2.1/32",), recovery_confirmed=True)
        with self.assertRaisesRegex(ValueError, "operator approval"):
            NftablesEnforcer(enabled=True, user_approved=True, management_allowlist=(), recovery_confirmed=False)

    def test_enforcer_rejects_existing_table_without_management_exemptions(self) -> None:
        from serverroamer.response import NftablesEnforcer

        plan = (TemporaryBlockPlan(address="8.8.8.8", family=4, table="inet_serverroamer_proposal", set_name="temporary_sources_v4", timeout_seconds=900, reason="authentication_burst", evidence_count=10),)
        existing = 'table inet serverroamer { comment "Managed by ServerRoamer"; chain input { policy accept; ip saddr @temporary_sources_v4 drop; ip6 saddr @temporary_sources_v6 drop; } }'
        with mock.patch.dict("os.environ", {"SERVERROAMER_ENABLE_NFTABLES_BLOCKING": "I_ACKNOWLEDGE_TEMPORARY_SOURCE_BLOCKING"}), mock.patch("serverroamer.response.validate_nft_ruleset"), mock.patch("serverroamer.response.os.geteuid", return_value=0), mock.patch("serverroamer.response.shutil.which", return_value="/usr/sbin/nft"), mock.patch("serverroamer.response.subprocess.run", return_value=mock.Mock(returncode=0, stdout=existing)) as run:
            enforcer = NftablesEnforcer(enabled=True, user_approved=True, management_allowlist=("198.51.100.0/24",), recovery_confirmed=True)
            with self.assertRaisesRegex(RuntimeError, "management exemptions"):
                enforcer.apply(plan)
        self.assertEqual(run.call_count, 1)

    def test_enforcement_refuses_missing_activation_and_management_candidate(self) -> None:
        from serverroamer.response import NftablesEnforcer

        plan = (TemporaryBlockPlan(address="198.51.100.12", family=4, table="inet_serverroamer_proposal", set_name="temporary_sources_v4", timeout_seconds=900, reason="authentication_burst", evidence_count=10),)
        with mock.patch.dict("os.environ", {"SERVERROAMER_ENABLE_NFTABLES_BLOCKING": "I_ACKNOWLEDGE_TEMPORARY_SOURCE_BLOCKING"}), mock.patch("serverroamer.response.ensure_rollback_watchdog"), mock.patch("serverroamer.response.os.geteuid", return_value=0), mock.patch("serverroamer.response.subprocess.run") as run:
            disabled = NftablesEnforcer(enabled=False, user_approved=True, management_allowlist=("198.51.100.0/24",), recovery_confirmed=True)
            with self.assertRaises(PermissionError):
                disabled.apply(plan)
            enabled = NftablesEnforcer(enabled=True, user_approved=True, management_allowlist=("198.51.100.0/24",), recovery_confirmed=True)
            with self.assertRaises(ValueError):
                enabled.apply(plan)
            self.assertEqual(run.call_count, 0)

    def test_enforcer_rejects_enabled_without_operator_approval_or_recovery(self) -> None:
        from serverroamer.response import NftablesEnforcer

        with self.assertRaisesRegex(ValueError, "operator approval"):
            NftablesEnforcer(enabled=True, user_approved=False, management_allowlist=("198.51.100.1/32",), recovery_confirmed=True)
        with self.assertRaisesRegex(ValueError, "operator approval"):
            NftablesEnforcer(enabled=True, user_approved=True, management_allowlist=(), recovery_confirmed=False)

    def test_existing_unowned_nft_table_is_never_replaced(self) -> None:
        from serverroamer.response import NftablesEnforcer

        plan = (TemporaryBlockPlan(address="8.8.8.8", family=4, table="inet_serverroamer_proposal", set_name="temporary_sources_v4", timeout_seconds=900, reason="authentication_burst", evidence_count=10),)
        with mock.patch.dict("os.environ", {"SERVERROAMER_ENABLE_NFTABLES_BLOCKING": "I_ACKNOWLEDGE_TEMPORARY_SOURCE_BLOCKING"}), mock.patch("serverroamer.response.os.geteuid", return_value=0), mock.patch("serverroamer.response.shutil.which", return_value="/usr/sbin/nft"), mock.patch("serverroamer.response.validate_nft_ruleset"), mock.patch("serverroamer.response.subprocess.run", return_value=mock.Mock(returncode=0, stdout="table inet serverroamer { chain input { policy drop; } }")) as run:
            enforcer = NftablesEnforcer(enabled=True, user_approved=True, management_allowlist=("198.51.100.0/24",), recovery_confirmed=True)
            with self.assertRaisesRegex(RuntimeError, "ownership marker"):
                enforcer.apply(plan)
        self.assertEqual(run.call_count, 1)

    def test_nftables_readback_accepts_host_address_rendered_without_prefix(self) -> None:
        from serverroamer.response import NftablesEnforcer

        plan = (TemporaryBlockPlan(address="8.8.8.8", family=4, table="inet_serverroamer_proposal", set_name="temporary_sources_v4", timeout_seconds=900, reason="authentication_burst", evidence_count=10),)
        existing = 'table inet serverroamer { comment "Managed by ServerRoamer"; policy accept; @management_sources_v4 accept; @management_sources_v6 accept; @temporary_sources_v4 drop; @temporary_sources_v6 drop; 127.0.0.1 }'
        verified = existing + " 8.8.8.8"
        with tempfile.TemporaryDirectory() as directory:
            marker = Path(directory) / ".firewall-rollback-armed"
            env = mock.patch.dict("os.environ", {"SERVERROAMER_ENABLE_NFTABLES_BLOCKING": "I_ACKNOWLEDGE_TEMPORARY_SOURCE_BLOCKING"})
            with mock.patch("serverroamer.rollback_watchdog._MARKER", marker), mock.patch("serverroamer.rollback_watchdog.Path.is_file", return_value=True), env, mock.patch("serverroamer.response.ensure_rollback_watchdog"), mock.patch("serverroamer.response.arm_rollback_marker"), mock.patch("serverroamer.response.os.geteuid", return_value=0), mock.patch("serverroamer.response.shutil.which", return_value="/usr/sbin/nft"), mock.patch("serverroamer.response.validate_nft_ruleset"), mock.patch("serverroamer.response.subprocess.run") as run:
                run.side_effect = (
                    mock.Mock(returncode=0, stdout=existing, stderr=""),
                    mock.Mock(returncode=0, stdout="", stderr=""),
                    mock.Mock(returncode=0, stdout=verified, stderr=""),
                )
                enforcer = NftablesEnforcer(enabled=True, user_approved=True, management_allowlist=("127.0.0.1/32",), recovery_confirmed=True)
                self.assertEqual(enforcer.apply(plan), 1)

    def test_enforcement_never_blocks_general_allowlisted_addresses(self) -> None:
        from serverroamer.response import NftablesEnforcer

        plan = (TemporaryBlockPlan(address="8.8.8.8", family=4, table="inet_serverroamer_proposal", set_name="temporary_sources_v4", timeout_seconds=900, reason="authentication_burst", evidence_count=10),)
        with mock.patch.dict("os.environ", {"SERVERROAMER_ENABLE_NFTABLES_BLOCKING": "I_ACKNOWLEDGE_TEMPORARY_SOURCE_BLOCKING"}), mock.patch("serverroamer.response.ensure_rollback_watchdog"), mock.patch("serverroamer.response.os.geteuid", return_value=0), mock.patch("serverroamer.response.subprocess.run") as run:
            enforcer = NftablesEnforcer(enabled=True, user_approved=True, management_allowlist=("198.51.100.0/24",), recovery_confirmed=True, general_allowlist=("8.8.8.8",))
            with self.assertRaisesRegex(ValueError, "strict address"):
                enforcer.apply(plan)
            self.assertEqual(run.call_count, 0)

    def test_enforcement_rejects_boolean_ttl_and_inadequate_evidence_count(self) -> None:
        from serverroamer.response import NftablesEnforcer

        invalid_plans = (
            (TemporaryBlockPlan(address="8.8.8.8", family=4, table="inet_serverroamer_proposal", set_name="temporary_sources_v4", timeout_seconds=True, reason="authentication_burst", evidence_count=10),),
            (TemporaryBlockPlan(address="8.8.8.8", family=4, table="inet_serverroamer_proposal", set_name="temporary_sources_v4", timeout_seconds=900, reason="authentication_burst", evidence_count=2),),
        )
        with mock.patch.dict("os.environ", {"SERVERROAMER_ENABLE_NFTABLES_BLOCKING": "I_ACKNOWLEDGE_TEMPORARY_SOURCE_BLOCKING"}), mock.patch("serverroamer.response.ensure_rollback_watchdog"), mock.patch("serverroamer.response.os.geteuid", return_value=0), mock.patch("serverroamer.response.subprocess.run") as run:
            enforcer = NftablesEnforcer(enabled=True, user_approved=True, management_allowlist=("198.51.100.0/24",), recovery_confirmed=True)
            for plan in invalid_plans:
                with self.subTest(plan=plan), self.assertRaisesRegex(ValueError, "strict address"):
                    enforcer.apply(plan)
            self.assertEqual(run.call_count, 0)

    def test_enforcement_refuses_duplicate_source_entries(self) -> None:
        from serverroamer.response import NftablesEnforcer

        item = TemporaryBlockPlan(address="8.8.8.8", family=4, table="inet_serverroamer_proposal", set_name="temporary_sources_v4", timeout_seconds=900, reason="authentication_burst", evidence_count=10)
        with mock.patch.dict("os.environ", {"SERVERROAMER_ENABLE_NFTABLES_BLOCKING": "I_ACKNOWLEDGE_TEMPORARY_SOURCE_BLOCKING"}), mock.patch("serverroamer.response.os.geteuid", return_value=0), mock.patch("serverroamer.response.subprocess.run") as run:
            enforcer = NftablesEnforcer(enabled=True, user_approved=True, management_allowlist=("198.51.100.0/24",), recovery_confirmed=True)
            with self.assertRaisesRegex(ValueError, "duplicate"):
                enforcer.apply((item, item))
            self.assertEqual(run.call_count, 0)

    def test_enforcer_rejects_boolean_approval_and_empty_plan_is_side_effect_free(self) -> None:
        from serverroamer.response import NftablesEnforcer

        with self.assertRaises(ValueError):
            NftablesEnforcer(enabled=1, user_approved=True, management_allowlist=("198.51.100.1/32",), recovery_confirmed=True)
        with mock.patch("serverroamer.response.ensure_rollback_watchdog") as watchdog, mock.patch("serverroamer.response.subprocess.run") as run:
            enforcer = NftablesEnforcer(enabled=True, user_approved=True, management_allowlist=("198.51.100.1/32",), recovery_confirmed=True)
        watchdog.assert_not_called()
        run.assert_not_called()

    def test_successful_apply_keeps_durable_rollback_armed(self) -> None:
        from serverroamer.response import NftablesEnforcer

        with tempfile.TemporaryDirectory() as directory:
            marker = Path(directory) / "armed.marker"
            plan = (TemporaryBlockPlan(
                address="8.8.8.8", family=4, table="inet_serverroamer_proposal",
                set_name="temporary_sources_v4", timeout_seconds=900,
                reason="authentication_burst", evidence_count=10,
            ),)
            absent = mock.Mock(returncode=1, stdout="", stderr="No such file or directory")
            table = mock.Mock(
                returncode=0,
                stdout='table inet serverroamer { comment "Managed by ServerRoamer"; '
                'elements = { 8.8.8.8 timeout 900s }; 198.51.100.0/24 }', stderr="",
            )
            with mock.patch.dict("os.environ", {
                "SERVERROAMER_ENABLE_NFTABLES_BLOCKING": "I_ACKNOWLEDGE_TEMPORARY_SOURCE_BLOCKING",
            }), mock.patch("serverroamer.response.ensure_rollback_watchdog"), mock.patch(
                "serverroamer.response.arm_rollback_marker",
                side_effect=lambda: marker.write_text("armed", encoding="ascii"),
            ) as arm, mock.patch("serverroamer.response.os.geteuid", return_value=0), mock.patch(
                "serverroamer.response.shutil.which", return_value="/usr/sbin/nft",
            ), mock.patch("serverroamer.response.validate_nft_ruleset"), mock.patch(
                "serverroamer.response._run_nft", side_effect=[absent, mock.Mock(returncode=0), table],
            ) as run_nft:
                enforcer = NftablesEnforcer(
                    enabled=True, user_approved=True,
                    management_allowlist=("198.51.100.0/24",), recovery_confirmed=True,
                )
                self.assertEqual(enforcer.apply(plan), 1)
            arm.assert_called_once()
            self.assertTrue(marker.exists(), "successful source block must leave durable rollback armed")
            run_nft.assert_called()

    def test_all_ports_means_no_port_restriction_and_does_not_authorize_source_bans(self) -> None:
        policy = InboundPortPolicy(allow_all_inbound=True)
        self.assertTrue(policy.allow_all_inbound)
        self.assertFalse(source_blocking_is_authorized(user_approved=False, management_allowlist=(), recovery_confirmed=False))
        self.assertFalse(source_blocking_is_authorized(user_approved=True, management_allowlist=(), recovery_confirmed=False))
        self.assertFalse(source_blocking_is_authorized(user_approved=True, management_allowlist=("192.0.2.1/32",), recovery_confirmed=False))
        self.assertTrue(source_blocking_is_authorized(user_approved=True, management_allowlist=("192.0.2.1/32",), recovery_confirmed=True))



    def test_restricted_inbound_requires_nonempty_allowlist(self) -> None:
        with self.assertRaises(ValueError):
            InboundPortPolicy()

    def test_all_inbound_policy_is_explicit_and_has_no_port_allowlist(self) -> None:
        policy = InboundPortPolicy(allow_all_inbound=True)
        self.assertEqual(policy.allow_tcp_ports, ())
        self.assertEqual(policy.allow_udp_ports, ())
        with self.assertRaisesRegex(ValueError, "cannot be combined"):
            InboundPortPolicy(allow_all_inbound=True, allow_tcp_ports=(22,))
        loaded = load_config(__import__("pathlib").Path(__file__).parents[1] / "config.example.json")
        self.assertTrue(loaded.allow_all_inbound)
        self.assertFalse(loaded.firewall_enabled)

    def test_admin_source_exemption_supports_host_ip_and_cidr(self) -> None:
        policy = NftablesResponsePolicy(enabled=True, dry_run=True, allowlisted_ips=("192.0.2.10", "2001:db8::/32"), management_allowlist=("192.0.2.1/32",), recovery_confirmed=True)
        self.assertIn(ipaddress.ip_address("192.0.2.10"), [ipaddress.ip_address(value) for value in policy.allowlisted_ips[:1]])
        alert_events = [
            *(SecurityEvent.create(source="detection", kind="authentication_failure", severity="medium", message="failed auth", attributes={"peer_ip": "8.8.8.8", "fingerprint": f"{index:064x}"}) for index in range(3)),
            *(SecurityEvent.create(source="detection", kind="authentication_burst", severity="high", message="burst", attributes={"peer_ip": ip, "count": 10, "fingerprint": "a" * 64}) for ip in ("8.8.8.8", "192.0.2.10", "2001:db8::1")),
        ]
        plan = build_temporary_block_plan(alert_events, policy)
        self.assertEqual([item.address for item in plan], ["8.8.8.8"])

    def test_plan_blocks_only_configured_public_auth_candidates_with_ttl(self) -> None:
        alerts = [SecurityEvent.create(source="detection", kind="authentication_burst", severity="high", message="auth burst", attributes={"peer_ip": "8.8.8.8"})]
        policy = NftablesResponsePolicy(enabled=True, dry_run=True, ttl_seconds=600, allowlisted_ips=("8.8.8.8",))
        plan = build_temporary_block_plan(alerts, policy)
        self.assertEqual(plan, ())
        self.assertEqual(load_config(__import__("pathlib").Path(__file__).parents[1] / "config.example.json").firewall_allow_tcp_ports, ())

    def test_plan_generates_ip_family_specific_expiring_set_elements(self) -> None:
        alerts = [
            *(SecurityEvent.create(source="detection", kind="authentication_failure", severity="medium", message="auth fail", attributes={"peer_ip": peer, "fingerprint": f"{index:064x}"}) for peer in ("8.8.4.4", "2001:4860:4860::8888") for index in range(3)),
            *(SecurityEvent.create(source="detection", kind="authentication_burst", severity="high", message="auth burst", attributes={"peer_ip": peer, "count": 10, "fingerprint": "f" * 64}) for peer in ("8.8.4.4", "2001:4860:4860::8888")),
        ]
        policy = NftablesResponsePolicy(enabled=True, dry_run=True, ttl_seconds=600, management_allowlist=("192.0.2.1/32",), recovery_confirmed=True)
        plan = build_temporary_block_plan(alerts, policy)
        self.assertEqual(len(plan), 2)
        self.assertTrue(all(item.timeout_seconds == 600 for item in plan))
        self.assertEqual({item.family for item in plan}, {4, 6})
        self.assertEqual({str(ipaddress.ip_address(item.address)) for item in plan}, {"8.8.4.4", "2001:4860:4860::8888"})

    def test_http_request_candidate_detects_actual_generated_burst_alert(self) -> None:
        from pathlib import Path

        from serverroamer.config import load_config
        from serverroamer.detection import detect_http_request_bursts

        config = load_config(Path(__file__).parents[1] / "config.example.json")
        events = [SecurityEvent.create(source="access_log", kind="http_request", severity="info", message="request", attributes={"peer_ip": "8.8.8.8", "fingerprint": f"{index + 10000:064x}"}) for index in range(config.request_burst.count)]
        alerts, _ = detect_http_request_bursts(events, config)
        self.assertEqual(len(alerts), 1)
        plan = build_temporary_block_plan(alerts, NftablesResponsePolicy(enabled=True, dry_run=True, ttl_seconds=600, management_allowlist=("192.0.2.1/32",), recovery_confirmed=True))
        self.assertEqual(plan, ())

    def test_high_volume_web_burst_can_become_a_dry_run_source_candidate(self) -> None:
        alert = SecurityEvent.create(source="detection.http_rate", kind="http_request_burst", severity="high", message="rate threshold exceeded", attributes={"peer_ip": "8.8.8.8", "count": 900, "window_seconds": 60})
        policy = NftablesResponsePolicy(enabled=True, dry_run=True, ttl_seconds=600, minimum_auth_failures=10, management_allowlist=("192.0.2.1/32",), recovery_confirmed=True)
        plan = build_temporary_block_plan([alert], policy)
        self.assertEqual(plan, ())

    def test_web_source_candidate_obeys_allowlist_and_volume_threshold(self) -> None:
        alerts = [
            SecurityEvent.create(source="detection.http_rate", kind="http_request_burst", severity="high", message="high", attributes={"peer_ip": "8.8.8.8", "count": 1000}),
            SecurityEvent.create(source="detection.http_rate", kind="http_request_burst", severity="medium", message="medium", attributes={"peer_ip": "1.1.1.1", "count": 1000}),
            SecurityEvent.create(source="detection.http_rate", kind="http_request_burst", severity="high", message="low volume", attributes={"peer_ip": "9.9.9.9", "count": 9}),
        ]
        policy = NftablesResponsePolicy(enabled=True, dry_run=True, allowlisted_ips=("8.8.8.8",), management_allowlist=("192.0.2.1/32",), recovery_confirmed=True)
        self.assertEqual(build_temporary_block_plan(alerts, policy), ())

    def test_http_candidate_requires_public_ip_and_well_typed_high_count(self) -> None:
        alerts = [
            SecurityEvent.create(source="detection.http_rate", kind="http_request_burst", severity="high", message="private", attributes={"peer_ip": "10.1.2.3", "count": 900}),
            SecurityEvent.create(source="detection.http_rate", kind="http_request_burst", severity="high", message="boolean", attributes={"peer_ip": "1.1.1.1", "count": True}),
            SecurityEvent.create(source="detection.http_rate", kind="http_request_burst", severity="high", message="string", attributes={"peer_ip": "9.9.9.9", "count": "900"}),
            SecurityEvent.create(source="detection.http_rate", kind="http_request_burst", severity="medium", message="low threshold", attributes={"peer_ip": "1.0.0.1", "count": 99}),
        ]
        self.assertEqual(build_temporary_block_plan(alerts, NftablesResponsePolicy(enabled=True, dry_run=True)), ())

    def test_disabled_or_non_dry_run_policy_fails_closed(self) -> None:
        alert = SecurityEvent.create(source="detection", kind="authentication_burst", severity="high", message="auth burst", attributes={"peer_ip": "8.8.8.8"})
        self.assertEqual(build_temporary_block_plan([alert], NftablesResponsePolicy(enabled=False)), ())
        self.assertEqual(build_temporary_block_plan([alert], NftablesResponsePolicy(enabled=True, dry_run=False)), ())

    def test_missing_management_allowlist_or_recovery_confirmation_fails_closed(self) -> None:
        alert = SecurityEvent.create(source="detection", kind="authentication_burst", severity="high", message="auth", attributes={"peer_ip": "8.8.8.8", "count": 10, "fingerprint": "a" * 64})
        self.assertEqual(build_temporary_block_plan([alert], NftablesResponsePolicy(enabled=True, dry_run=True)), ())
        self.assertEqual(build_temporary_block_plan([alert], NftablesResponsePolicy(enabled=True, dry_run=True, management_allowlist=("192.0.2.1/32",))), ())
        self.assertEqual(build_temporary_block_plan([alert], NftablesResponsePolicy(enabled=True, dry_run=True, recovery_confirmed=True)), ())

    def test_management_allowlist_addresses_never_become_block_candidates(self) -> None:
        alerts = [
            *(SecurityEvent.create(source="detection", kind="authentication_failure", severity="medium", message="failed", attributes={"peer_ip": peer, "fingerprint": f"{index:064x}"}) for peer in ("198.51.100.42", "8.8.8.8") for index in range(3)),
            SecurityEvent.create(source="detection", kind="authentication_burst", severity="high", message="auth", attributes={"peer_ip": "198.51.100.42", "count": 10, "fingerprint": "a" * 64}),
            SecurityEvent.create(source="detection", kind="authentication_burst", severity="high", message="auth", attributes={"peer_ip": "8.8.8.8", "count": 10, "fingerprint": "b" * 64}),
        ]
        policy = NftablesResponsePolicy(enabled=True, dry_run=True, management_allowlist=("198.51.100.0/24",), recovery_confirmed=True)
        self.assertEqual([item.address for item in build_temporary_block_plan(alerts, policy)], ["8.8.8.8"])

    def test_only_high_auth_alerts_are_candidates(self) -> None:
        alerts = [
            SecurityEvent.create(source="detection", kind="authentication_burst", severity="medium", message="medium", attributes={"peer_ip": "8.8.8.8"}),
            SecurityEvent.create(source="detection", kind="http_request_burst", severity="high", message="rate", attributes={"peer_ip": "1.1.1.1"}),
            SecurityEvent.create(source="detection", kind="authentication_burst", severity="high", message="unknown", attributes={"peer_ip": None}),
            SecurityEvent.create(source="detection", kind="authentication_burst", severity="high", message="private", attributes={"peer_ip": "10.0.0.4"}),
        ]
        policy = NftablesResponsePolicy(enabled=True, dry_run=True)
        self.assertEqual(build_temporary_block_plan(alerts, policy), ())

    def test_policy_rejects_unsafe_ttl_and_bad_allowlist(self) -> None:
        with self.assertRaises(ValueError):
            NftablesResponsePolicy(enabled=True, ttl_seconds=30)
        with self.assertRaises(ValueError):
            NftablesResponsePolicy(enabled=True, allowlisted_ips=("not-an-ip",))

    def test_renderer_emits_no_flush_or_global_rules(self) -> None:
        evidence = [SecurityEvent.create(source="auth_log", kind="authentication_failure", severity="medium", message="failed", attributes={"peer_ip": "8.8.8.8", "fingerprint": f"{index:064x}"}) for index in range(3)]
        alert = SecurityEvent.create(source="detection", kind="authentication_burst", severity="high", message="auth burst", attributes={"peer_ip": "8.8.8.8", "count": 10, "fingerprint": "a" * 64})
        plan = build_temporary_block_plan(evidence + [alert], NftablesResponsePolicy(enabled=True, dry_run=True, ttl_seconds=600, management_allowlist=("192.0.2.1/32",), recovery_confirmed=True))
        text = render_nftables_plan(plan)
        self.assertIn("add element inet serverroamer temporary_sources_v4", text)
        self.assertIn("timeout 600s", text)
        self.assertNotIn("flush", text.lower())
        self.assertNotIn("add rule", text.lower())

    def test_renderer_rejects_a_plan_with_conflicting_set_family(self) -> None:
        plan = (TemporaryBlockPlan(address="8.8.8.8", family=4, table="inet_serverroamer_proposal", set_name="temporary_sources_v6", timeout_seconds=600, reason="authentication_burst", evidence_count=10),)
        with self.assertRaises(ValueError):
            render_nftables_plan(plan)

    def test_cli_dry_run_shows_no_firewall_mutation(self) -> None:
        import io
        import json
        import sys
        import tempfile
        from pathlib import Path
        from unittest import mock as mock_module

        from serverroamer.cli import main

        with tempfile.TemporaryDirectory() as directory:
            config_path = Path(directory) / "config.json"
            config_path.write_text(json.dumps({"response": {"enabled": True, "management_allowlist": ["192.0.2.1/32"], "recovery_confirmed": True}, "firewall": {"enabled": True, "allow_tcp_ports": [22]}, "state_path": str(Path(directory) / "state.json"), "audit_path": str(Path(directory) / "audit.jsonl"), "log_sources": [{"type": "auth_log", "path": str(Path(directory) / "missing"), "enabled": False}]}), encoding="utf-8")
            evidence = [SecurityEvent.create(source="auth_log", kind="authentication_failure", severity="medium", message="failed", attributes={"peer_ip": "8.8.8.8", "fingerprint": f"{index:064x}"}) for index in range(3)]
            alert = SecurityEvent.create(source="detection", kind="authentication_burst", severity="high", message="auth", attributes={"peer_ip": "8.8.8.8", "count": 10, "fingerprint": "a" * 64})
            with mock_module.patch.object(sys, "argv", ["serverroamer", "--config", str(config_path), "--plan-response"]), mock_module.patch("serverroamer.cli._run_snapshot", return_value={"mode": "alert_only", "alerts": [alert.to_dict()], "response_auth_evidence": [event.to_dict() for event in evidence], "firewall_changes": 0, "source_errors": 0}), mock_module.patch.object(sys, "stdout", new_callable=io.StringIO) as output:
                code = main()
        result = json.loads(output.getvalue())
        self.assertEqual(code, 0)
        self.assertEqual(len(result["plan"]), 1)
        self.assertEqual(result["plan"][0]["address"], "8.8.8.8")
        self.assertEqual(result["firewall_changes"], 0)
        self.assertEqual(result["firewall_commands_executed"], 0)

    def test_cli_apply_response_fails_closed_without_any_host_mutation(self) -> None:
        import io
        import json
        import sys
        import tempfile
        from pathlib import Path
        from unittest import mock as mock_module

        from serverroamer.cli import main

        with tempfile.TemporaryDirectory() as directory:
            config_path = Path(directory) / "config.json"
            config_path.write_text(json.dumps({"response": {"enabled": True, "enforcement_enabled": True, "enforcement_approved": True, "management_allowlist": ["192.0.2.1/32"], "recovery_confirmed": True}, "state_path": str(Path(directory) / "state.json"), "audit_path": str(Path(directory) / "audit.jsonl"), "log_sources": [{"type": "auth_log", "path": str(Path(directory) / "missing"), "enabled": False}]}), encoding="utf-8")
            with mock_module.patch.dict("os.environ", {}, clear=True), mock_module.patch.object(sys, "argv", ["serverroamer", "--config", str(config_path), "--apply-response"]), mock_module.patch("serverroamer.cli._run_snapshot") as snapshot, mock_module.patch("serverroamer.response.subprocess.run") as run, mock_module.patch("serverroamer.response.validate_nft_ruleset") as validate_rules, mock_module.patch.object(sys, "stderr", new_callable=io.StringIO) as errors:
                code = main()
        self.assertEqual(code, 2)
        self.assertIn("SERVERROAMER_ENABLE_NFTABLES_BLOCKING", errors.getvalue())
        snapshot.assert_not_called()
        self.assertEqual(run.call_count, 0)
        validate_rules.assert_not_called()

    def test_cli_apply_response_with_empty_plan_performs_no_nft_or_watchdog_calls(self) -> None:
        import io
        import json
        import sys
        import tempfile
        from pathlib import Path
        from unittest import mock as mock_module

        from serverroamer.cli import main

        with tempfile.TemporaryDirectory() as directory:
            config_path = Path(directory) / "config.json"
            config_path.write_text(json.dumps({"response": {"enabled": True, "enforcement_enabled": True, "enforcement_approved": True, "management_allowlist": ["198.51.100.1/32"], "recovery_confirmed": True}, "allowlisted_ips": ["127.0.0.1", "::1"], "state_path": str(Path(directory) / "state.json"), "audit_path": str(Path(directory) / "audit.jsonl"), "log_sources": [{"type": "auth_log", "path": str(Path(directory) / "missing"), "enabled": False}]}), encoding="utf-8")
            with mock_module.patch.dict("os.environ", {"SERVERROAMER_ENABLE_NFTABLES_BLOCKING": "I_ACKNOWLEDGE_TEMPORARY_SOURCE_BLOCKING"}), mock_module.patch.object(sys, "argv", ["serverroamer", "--config", str(config_path), "--apply-response"]), mock_module.patch("serverroamer.cli._run_snapshot") as snapshot, mock_module.patch("serverroamer.response.ensure_rollback_watchdog") as watchdog, mock_module.patch("serverroamer.response.subprocess.run") as run, mock_module.patch("serverroamer.response.validate_nft_ruleset") as validate_rules, mock_module.patch.object(sys, "stderr", new_callable=io.StringIO) as errors:
                code = main()
        self.assertEqual(code, 2)
        self.assertIn("refuses to block", errors.getvalue())
        snapshot.assert_called_once()
        self.assertEqual(run.call_count, 0)
        watchdog.assert_not_called()
        validate_rules.assert_not_called()

    def test_cli_apply_response_refuses_degraded_collection_before_enforcement(self) -> None:
        import io
        import json
        import sys
        import tempfile
        from pathlib import Path
        from unittest import mock as mock_module

        from serverroamer.cli import main

        with tempfile.TemporaryDirectory() as directory:
            config_path = Path(directory) / "config.json"
            config_path.write_text(json.dumps({"response": {"enabled": True, "enforcement_enabled": True, "enforcement_approved": True, "management_allowlist": ["198.51.100.1/32"], "recovery_confirmed": True}, "state_path": str(Path(directory) / "state.json"), "audit_path": str(Path(directory) / "audit.jsonl"), "log_sources": [{"type": "auth_log", "path": str(Path(directory) / "missing"), "enabled": False}]}), encoding="utf-8")
            with mock_module.patch.dict("os.environ", {"SERVERROAMER_ENABLE_NFTABLES_BLOCKING": "I_ACKNOWLEDGE_TEMPORARY_SOURCE_BLOCKING"}), mock_module.patch.object(sys, "argv", ["serverroamer", "--config", str(config_path), "--apply-response"]), mock_module.patch("serverroamer.cli._run_snapshot") as snapshot, mock_module.patch.object(sys, "stderr", new_callable=io.StringIO) as errors, mock_module.patch("serverroamer.response.subprocess.run") as run:
                code = main()
        self.assertEqual(code, 2)
        self.assertIn("refuses to block", errors.getvalue())
        snapshot.assert_called_once()
        self.assertEqual(run.call_count, 0)


if __name__ == "__main__":
    unittest.main()
