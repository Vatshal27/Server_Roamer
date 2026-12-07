from __future__ import annotations

import hashlib
import json
import os
import tempfile
import unittest
from datetime import UTC, datetime
from pathlib import Path
from unittest import mock

from serverroamer.automatic_response import (
    APPROVED_SCENARIOS,
    _request_payload,
    apply_automatic_response,
    apply_request_in_privileged_worker,
    run_security_test_interface,
)
from serverroamer.models import SecurityEvent
from serverroamer.response import NftablesEnforcer, TemporaryBlockPlan


class AutomaticResponseTests(unittest.TestCase):
    def _finish(self) -> bool:
        return True

    def test_ai_interface_executes_all_registered_scenarios_and_writes_actual_results(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            for scenario in sorted(APPROVED_SCENARIOS):
                decision = root / f"{scenario}.json"
                results = root / f"{scenario}.results.json"
                decision.write_text(json.dumps({"schema_version": 1, "scenario": scenario}), encoding="utf-8")
                with mock.patch(
                    "serverroamer.automatic_response._execute_lab_scenario",
                    return_value=("synthetic_dry_run", {"want": True}, {"observed": True}, True),
                ):
                    result = run_security_test_interface(decision, results, timeout_seconds=30)
                saved = json.loads(results.read_text(encoding="utf-8"))
                self.assertEqual(result["status"], "pass")
                self.assertEqual(saved["actual_observations"], {"observed": True})
                self.assertEqual(saved["scenario"], scenario)

    def test_ai_interface_rejects_non_allowlisted_or_extra_fields(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            for payload in (
                {"schema_version": 1, "scenario": "unknown"},
                {"schema_version": 1, "scenario": "detection_threshold", "command": "id"},
            ):
                decision, results = root / "decision.json", root / "results.json"
                decision.write_text(json.dumps(payload), encoding="utf-8")
                with mock.patch("serverroamer.automatic_response._execute_lab_scenario") as execute:
                    result = run_security_test_interface(decision, results)
                self.assertEqual(result["status"], "fail")
                self.assertEqual(result["execution_type"], "not_executed")
                execute.assert_not_called()

    def test_ai_interface_malformed_json_writes_failure_record(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            decision, results = Path(directory) / "decision.json", Path(directory) / "results.json"
            decision.write_text('{"schema_version": 1,', encoding="utf-8")
            result = run_security_test_interface(decision, results)
            self.assertEqual(result["status"], "fail")
            self.assertIn("errors", result)

    def test_ai_interface_timeout_is_reported_as_failure_without_fake_observations(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            decision, results = Path(directory) / "decision.json", Path(directory) / "results.json"
            decision.write_text(json.dumps({"schema_version": 1, "scenario": "detection_threshold"}), encoding="utf-8")
            with mock.patch("serverroamer.automatic_response._run_lab_scenario_bounded", side_effect=TimeoutError("bounded timeout")):
                result = run_security_test_interface(decision, results)
            self.assertEqual(result["status"], "fail")
            self.assertIsNone(result["actual_observations"])
            self.assertIn("bounded timeout", str(result["errors"]))

    def test_ai_interface_bounds_timeout_and_handles_runner_failure(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            decision, results = Path(directory) / "decision.json", Path(directory) / "results.json"
            decision.write_text(json.dumps({"schema_version": 1, "scenario": "block_expiration"}), encoding="utf-8")
            record = run_security_test_interface(decision, results, timeout_seconds=1)
            self.assertEqual(record["status"], "fail")
            self.assertIn("at least 10", str(record["errors"]))

    def test_monitor_cycle_submits_correlated_auth_evidence_to_privileged_adapter(self) -> None:
        stamp = datetime.now(UTC).isoformat()
        evidence = [
            SecurityEvent(
                timestamp=stamp,
                source="auth_log", kind="authentication_failure", severity="info",
                message="authentication failure", attributes={
                    "peer_ip": "8.8.8.8", "fingerprint": f"{index:064x}",
                },
            )
            for index in range(10)
        ]
        alert = SecurityEvent(
            timestamp=stamp,
            source="detection.auth_burst", kind="authentication_burst", severity="high",
            message="authentication burst", attributes={
                "peer_ip": "8.8.8.8", "count": 10, "window_seconds": 60,
            },
        )
        with tempfile.TemporaryDirectory() as directory:
            config = Path(directory) / "config.json"
            config.write_text(json.dumps({"response": {
                "enabled": True, "enforcement_enabled": True, "enforcement_approved": True,
                "management_allowlist": ["192.0.2.0/24"], "recovery_confirmed": True,
                "ttl_seconds": 900,
            }}), encoding="utf-8")
            with mock.patch.dict("os.environ", {
                "SERVERROAMER_ENABLE_NFTABLES_BLOCKING": "I_ACKNOWLEDGE_TEMPORARY_SOURCE_BLOCKING",
            }), mock.patch("serverroamer.automatic_response.request_privileged_apply", return_value={
                "applied": 1,
                "plan": [{"address": "8.8.8.8", "family": 4, "timeout_seconds": 900,
                          "reason": "authentication_burst", "evidence_count": 10}],
            }) as request, mock.patch("serverroamer.automatic_response.audit_block_decision") as audit:
                result = apply_automatic_response(config, events=evidence + [alert], collection_status="ok")
        self.assertEqual(result["applied"], 1)
        request.assert_called_once()
        audit.assert_not_called()
        payload = request.call_args.args[0]
        self.assertEqual(len(payload["auth_evidence"]), 10)
        self.assertEqual(payload["alerts"][0]["kind"], "authentication_burst")

    def test_degraded_collection_never_contacts_privileged_adapter(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            config = Path(directory) / "config.json"
            config.write_text(json.dumps({"response": {
                "enabled": True, "enforcement_enabled": True, "enforcement_approved": True,
                "management_allowlist": ["192.0.2.0/24"], "recovery_confirmed": True,
            }}), encoding="utf-8")
            with mock.patch("serverroamer.automatic_response.request_privileged_apply") as request:
                with self.assertRaisesRegex(RuntimeError, "degraded"):
                    apply_automatic_response(config, events=[], collection_status="degraded")
        request.assert_not_called()

    def test_monitor_cycle_records_successful_block_decision_in_audit(self) -> None:
        from serverroamer.automatic_response import audit_block_decision

        plan = [{
            "address": "8.8.8.8", "family": 4, "timeout_seconds": 900,
            "reason": "authentication_burst", "evidence_count": 10,
        }]
        with tempfile.TemporaryDirectory() as directory:
            config = Path(directory) / "config.json"
            raw_config = json.dumps({
                "state_path": f"{directory}/state.json", "audit_path": f"{directory}/audit.jsonl",
            })
            config.write_text(raw_config, encoding="utf-8")
            with mock.patch("serverroamer.automatic_response.Store.append_audit") as append:
                audit_block_decision(config, plan=plan, expected_config_hash=hashlib.sha256(raw_config.encode()).hexdigest())
                append.assert_called_once()
                config.write_text("{}", encoding="utf-8")
                with self.assertRaisesRegex(RuntimeError, "policy changed"):
                    audit_block_decision(config, plan=plan, expected_config_hash=hashlib.sha256(raw_config.encode()).hexdigest())
        event = append.call_args.args[0][0]
        self.assertEqual(event.kind, "temporary_source_block_applied")
        self.assertEqual(event.attributes["peer_ip"], "8.8.8.8")

    def test_empty_monitor_plan_does_not_call_privileged_broker(self) -> None:
        from serverroamer.automatic_response import apply_automatic_response

        alert = SecurityEvent.create(
            source="detection.auth_burst", kind="authentication_burst", severity="high",
            message="burst", attributes={"peer_ip": "8.8.8.8", "count": 10},
        )
        with tempfile.TemporaryDirectory() as directory:
            config = Path(directory) / "config.json"
            config.write_text(json.dumps({"response": {
                "enabled": True, "enforcement_enabled": True, "enforcement_approved": True,
                "management_allowlist": ["192.0.2.0/24"], "recovery_confirmed": True,
            }}), encoding="utf-8")
            with mock.patch.dict("os.environ", {
                "SERVERROAMER_ENABLE_NFTABLES_BLOCKING": "I_ACKNOWLEDGE_TEMPORARY_SOURCE_BLOCKING",
            }), mock.patch("serverroamer.automatic_response.request_privileged_apply") as request:
                result = apply_automatic_response(config, events=[alert], collection_status="ok")
        self.assertEqual(result, {"applied": 0, "plan": []})
        request.assert_not_called()

    def test_monitor_loads_approved_config_and_applies_cycle_plan_automatically(self) -> None:
        from serverroamer.automatic_response import apply_automatic_response

        with tempfile.TemporaryDirectory() as directory:
            config = Path(directory) / "config.json"
            config.write_text(json.dumps({"response": {
                "enabled": True, "enforcement_enabled": True, "enforcement_approved": True,
                "management_allowlist": ["192.0.2.0/24"], "recovery_confirmed": True,
            }}), encoding="utf-8")
            evidence = [
                SecurityEvent.create(
                    source="auth_log", kind="authentication_failure", severity="info",
                    message="auth failure", attributes={
                        "peer_ip": "8.8.8.8", "fingerprint": f"{index:064x}",
                    },
                ) for index in range(10)
            ]
            alert = SecurityEvent.create(
                source="detection.auth_burst", kind="authentication_burst", severity="high",
                message="burst", attributes={
                    "peer_ip": "8.8.8.8", "count": 10, "window_seconds": 60,
                },
            )
            with mock.patch.dict("os.environ", {
                "SERVERROAMER_ENABLE_NFTABLES_BLOCKING": "I_ACKNOWLEDGE_TEMPORARY_SOURCE_BLOCKING",
            }), mock.patch("serverroamer.automatic_response.request_privileged_apply", return_value={
                "applied": 1,
                "plan": [{
                    "address": "8.8.8.8", "family": 4, "timeout_seconds": 900,
                    "reason": "authentication_burst", "evidence_count": 10,
                }],
            }) as broker, mock.patch("serverroamer.automatic_response.audit_block_decision") as audit:
                result = apply_automatic_response(
                    config, events=evidence + [alert], collection_status="ok",
                )
        self.assertEqual(result["applied"], 1)
        broker.assert_called_once()
        audit.assert_not_called()

    def test_run_once_uses_approved_response_path_without_changing_default(self) -> None:
        from serverroamer.cli import run_once

        with tempfile.TemporaryDirectory() as directory:
            config = Path(directory) / "config.json"
            config.write_text(json.dumps({
                "state_path": f"{directory}/state.json",
                "audit_path": f"{directory}/audit.jsonl",
                "response": {
                    "enabled": True, "enforcement_enabled": True,
                    "enforcement_approved": True, "management_allowlist": ["192.0.2.0/24"],
                    "recovery_confirmed": True,
                },
            }), encoding="utf-8")
            with mock.patch.dict(os.environ, {
                "SERVERROAMER_ENABLE_NFTABLES_BLOCKING": "I_ACKNOWLEDGE_TEMPORARY_SOURCE_BLOCKING",
            }), mock.patch("serverroamer.cli.collect_auth_failures", return_value=[]), mock.patch(
                "serverroamer.cli.collect_journald_auth_failures", return_value=([], True),
            ), mock.patch("serverroamer.cli.collect_access_requests", return_value=[]), mock.patch(
                "serverroamer.cli.collect_system_resources", return_value=[],
            ), mock.patch("serverroamer.cli.collect_listening_sockets", return_value=[]), mock.patch(
                "serverroamer.cli.shutil.disk_usage", side_effect=OSError("test"),
            ), mock.patch("serverroamer.cli.Store.append_audit"), mock.patch(
                "serverroamer.cli.Store.save_state",
            ), mock.patch("serverroamer.cli.apply_automatic_response", return_value={
                "applied": 1,
                "plan": [{
                    "address": "8.8.8.8", "family": 4, "timeout_seconds": 900,
                    "reason": "authentication_burst", "evidence_count": 10,
                }],
            }) as broker:
                result = run_once(config)
        broker.assert_called_once()
        self.assertEqual(result["firewall_changes"], 1)
        self.assertTrue(any(item["kind"] == "temporary_source_block_applied" for item in result["alerts"]))

    def test_run_once_skips_automatic_response_when_not_configured(self) -> None:
        from serverroamer.cli import run_once

        with tempfile.TemporaryDirectory() as directory:
            config = Path(directory) / "config.json"
            config.write_text(json.dumps({
                "state_path": f"{directory}/state.json", "audit_path": f"{directory}/audit.jsonl",
            }), encoding="utf-8")
            with mock.patch("serverroamer.cli.collect_auth_failures", return_value=[]), mock.patch(
                "serverroamer.cli.collect_journald_auth_failures", return_value=([], True),
            ), mock.patch("serverroamer.cli.collect_access_requests", return_value=[]), mock.patch(
                "serverroamer.cli.collect_system_resources", return_value=[],
            ), mock.patch("serverroamer.cli.collect_listening_sockets", return_value=[]), mock.patch(
                "serverroamer.cli.shutil.disk_usage", side_effect=OSError("test"),
            ), mock.patch("serverroamer.cli.Store.append_audit"), mock.patch(
                "serverroamer.cli.Store.save_state",
            ), mock.patch("serverroamer.cli.apply_automatic_response") as broker:
                result = run_once(config)
        broker.assert_not_called()
        self.assertEqual(result["firewall_changes"], 0)

    def test_automatic_response_fails_closed_when_operator_gate_missing(self) -> None:
        from serverroamer.automatic_response import apply_automatic_response

        with tempfile.TemporaryDirectory() as directory:
            config = Path(directory) / "config.json"
            config.write_text(json.dumps({"response": {
                "enabled": True, "enforcement_enabled": True, "enforcement_approved": True,
                "management_allowlist": ["192.0.2.0/24"], "recovery_confirmed": True,
            }}), encoding="utf-8")
            with mock.patch.dict("os.environ", {}, clear=True), mock.patch(
                "serverroamer.automatic_response.request_privileged_apply",
            ) as broker:
                with self.assertRaises(PermissionError):
                    apply_automatic_response(config, events=[], collection_status="ok")
        broker.assert_not_called()

    def test_broker_handles_applied_response_and_waits_for_marker_removal(self) -> None:
        import socket

        from serverroamer.automatic_response import handle_connection

        with tempfile.TemporaryDirectory() as directory:
            config = Path(directory) / "config.json"
            config.write_text("{}", encoding="utf-8")
            server, client = socket.socketpair()
            try:
                with mock.patch("serverroamer.automatic_response.os.geteuid", return_value=1), mock.patch(
                    "serverroamer.automatic_response.struct.unpack", return_value=(1, 1, 1),
                ), mock.patch(
                    "serverroamer.automatic_response.apply_request_in_privileged_worker",
                    return_value={"applied": 1, "plan": [{
                        "address": "8.8.8.8", "reason": "authentication_burst",
                        "timeout_seconds": 300, "evidence_count": 10,
                    }]},
                ), mock.patch.dict(os.environ, {"SERVERROAMER_RESPONSE_WAIT_FOR_ROLLBACK": "1"}), mock.patch(
                    "serverroamer.automatic_response.Path.exists", return_value=False,
                ), mock.patch("serverroamer.automatic_response._read_line", return_value=b"{}"), mock.patch(
                    "serverroamer.automatic_response._append_applied_audit",
                ), mock.patch(
                    "serverroamer.automatic_response.print",
                ) as log_event:
                    handle_connection(server, config_path=config, expected_uid=1)
                    response = client.recv(2048)
                self.assertIn(b'"ok":true', response)
                self.assertIn("temporary_source_block_applied", log_event.call_args.args[0])
            finally:
                server.close()
                client.close()

    def test_apply_requires_separate_operator_acknowledgment(self) -> None:
        plan = (TemporaryBlockPlan(
            address="8.8.8.8", family=4, table="inet_serverroamer_proposal",
            set_name="temporary_sources_v4", timeout_seconds=300,
            reason="authentication_burst", evidence_count=10,
        ),)
        enforcer = NftablesEnforcer(
            enabled=True, user_approved=True, management_allowlist=("192.0.2.0/24",),
            recovery_confirmed=True,
        )
        with mock.patch.dict(os.environ, {}, clear=True), mock.patch(
            "serverroamer.response.os.geteuid", return_value=0,
        ):
            with self.assertRaises(PermissionError):
                enforcer.apply(plan)

    def test_privileged_worker_recomputes_plan_and_applies_only_validated_candidate(self) -> None:
        evidence = [SecurityEvent.create(
            source="auth_log", kind="authentication_failure", severity="info",
            message="auth failure", attributes={"peer_ip": "8.8.8.8", "fingerprint": f"{index:064x}"},
        ).to_dict() for index in range(10)]
        alert = SecurityEvent.create(
            source="detection.auth_burst", kind="authentication_burst", severity="high",
            message="burst", attributes={"peer_ip": "8.8.8.8", "count": 10, "window_seconds": 60},
        ).to_dict()
        with tempfile.TemporaryDirectory() as directory:
            config = Path(directory) / "config.json"
            config.write_text(json.dumps({"response": {
                "enabled": True, "enforcement_enabled": True, "enforcement_approved": True,
                "management_allowlist": ["192.0.2.0/24"], "recovery_confirmed": True,
                "ttl_seconds": 900,
            }}), encoding="utf-8")
            plan = mock.Mock()
            plan.apply.return_value = 1
            with mock.patch("serverroamer.automatic_response.NftablesEnforcer", return_value=plan) as enforcer:
                payload = _request_payload([
                    SecurityEvent(**item) for item in evidence
                ] + [SecurityEvent(**alert)], collection_status="ok")
                result = apply_request_in_privileged_worker({
                    **payload,
                }, config)
        self.assertEqual(result["applied"], 1)
        enforcer.assert_called_once()
        plan.apply.assert_called_once()
        self.assertEqual(result["plan"][0]["address"], "8.8.8.8")

    def test_privileged_worker_rejects_degraded_or_oversized_request_without_adapter(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            config = Path(directory) / "config.json"
            config.write_text("{}", encoding="utf-8")
            with mock.patch("serverroamer.automatic_response.NftablesEnforcer") as enforcer:
                with self.assertRaisesRegex(ValueError, "degraded"):
                    apply_request_in_privileged_worker({
                        "schema": 1, "request_id": "0" * 64, "collection_status": "degraded",
                        "auth_evidence": [], "alerts": [],
                    }, config)
                with self.assertRaisesRegex(ValueError, "bounds"):
                    apply_request_in_privileged_worker({
                        "schema": 1, "request_id": "0" * 64, "collection_status": "ok",
                        "auth_evidence": [{}] * 1001, "alerts": [],
                    }, config)
        enforcer.assert_not_called()

if __name__ == "__main__":
    unittest.main()
