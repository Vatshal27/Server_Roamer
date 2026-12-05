from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from serverroamer.config import ConfigError, load_config


class ResponsePolicyConfigTests(unittest.TestCase):
    def test_auth_response_cannot_enable_without_an_operator_recovery_cidr(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "config.json"
            path.write_text(json.dumps({"response": {"enabled": True}}), encoding="utf-8")
            with self.assertRaisesRegex(ConfigError, "management_allowlist"):
                load_config(path)

    def test_response_thresholds_and_expiring_block_ttl_are_configurable(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "config.json"
            path.write_text(json.dumps({"response": {"enabled": True, "minimum_auth_failures": 17, "minimum_http_requests": 250, "ttl_seconds": 720, "management_allowlist": ["192.0.2.0/24"], "recovery_confirmed": True}}), encoding="utf-8")
            config = load_config(path)
            self.assertTrue(config.response.enabled)
            self.assertEqual(config.response.minimum_auth_failures, 17)
            self.assertEqual(config.response.minimum_http_requests, 250)
            self.assertEqual(config.response.ttl_seconds, 720)

    def test_response_configuration_defaults_disabled(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "config.json"
            path.write_text("{}", encoding="utf-8")
            config = load_config(path)
            self.assertFalse(config.response.enabled)
            self.assertEqual(config.response.minimum_http_requests, 100)

    def test_response_config_rejects_unsafe_ranges_and_unknown_keys(self) -> None:
        bad_values = [
            {"enabled": "yes"},
            {"minimum_auth_failures": 1},
            {"minimum_http_requests": True},
            {"minimum_http_requests": 99},
            {"ttl_seconds": 60},
            {"extra": "unsupported"},
        ]
        for response in bad_values:
            with self.subTest(response=response), tempfile.TemporaryDirectory() as directory:
                path = Path(directory) / "config.json"
                path.write_text(json.dumps({"response": response}), encoding="utf-8")
                with self.assertRaises(ConfigError):
                    load_config(path)

    def test_response_allowlist_rejects_invalid_and_bool_recovery_flag(self) -> None:
        for response in (
            {"enabled": True, "management_allowlist": ["not-a-network"], "recovery_confirmed": True},
            {"enabled": True, "management_allowlist": ["198.51.100.1/32"], "recovery_confirmed": "yes"},
            {"enabled": True, "management_allowlist": [], "recovery_confirmed": True},
            {"enabled": True, "management_allowlist": ["198.51.100.1/32"], "recovery_confirmed": False},
        ):
            with self.subTest(response=response), tempfile.TemporaryDirectory() as directory:
                path = Path(directory) / "config.json"
                path.write_text(json.dumps({"response": response}), encoding="utf-8")
                with self.assertRaises(ConfigError):
                    load_config(path)

    def test_response_management_allowlist_must_be_separate_from_general_allowlist(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "config.json"
            path.write_text(json.dumps({"response": {"enabled": True, "management_allowlist": ["127.0.0.1/32"], "recovery_confirmed": True}, "allowlisted_ips": ["127.0.0.1"]}), encoding="utf-8")
            with self.assertRaisesRegex(ConfigError, "overlaps"):
                load_config(path)

    def test_explicitly_approved_enforcement_config_is_loadable(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "config.json"
            path.write_text(json.dumps({
                "response": {
                    "enabled": True,
                    "enforcement_enabled": True,
                    "enforcement_approved": True,
                    "management_allowlist": ["192.0.2.0/24"],
                    "recovery_confirmed": True,
                },
            }), encoding="utf-8")
            config = load_config(path)
        self.assertTrue(config.response.enabled)
        self.assertTrue(config.response.enforcement_enabled)
        self.assertTrue(config.response.enforcement_approved)
        self.assertEqual(config.response.management_allowlist, ("192.0.2.0/24",))

    def test_enforcement_requires_separate_explicit_approval_and_recovery(self) -> None:
        invalid = [
            {"response": {"enforcement_enabled": True}},
            {"response": {"enforcement_enabled": True, "enabled": True, "enforcement_approved": True}},
            {"response": {"enforcement_approved": True}},
        ]
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "config.json"
            path.write_text(json.dumps({"response": {"enforcement_approved": True}}), encoding="utf-8")
            with self.assertRaisesRegex(ConfigError, "enforcement_enabled"):
                load_config(path)
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "config.json"
            path.write_text(json.dumps({"response": {"enforcement_enabled": True}}), encoding="utf-8")
            with self.assertRaisesRegex(ConfigError, "enforcement_approved"):
                load_config(path)
        for raw in invalid:
            with self.subTest(raw=raw), tempfile.TemporaryDirectory() as directory:
                path = Path(directory) / "config.json"
                path.write_text(json.dumps(raw), encoding="utf-8")
                with self.assertRaises(ConfigError):
                    load_config(path)
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "config.json"
            path.write_text(json.dumps({"response": {"enforcement_enabled": True, "enforcement_approved": True, "enabled": True, "management_allowlist": ["192.0.2.0/24"], "recovery_confirmed": True}}), encoding="utf-8")
            config = load_config(path)
        self.assertTrue(config.response.enforcement_enabled)
        self.assertTrue(config.response.enforcement_approved)


if __name__ == "__main__":
    unittest.main()
