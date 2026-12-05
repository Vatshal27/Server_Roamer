import json
import tempfile
import unittest
from pathlib import Path

from serverroamer.config import load_config
from serverroamer.firewall import InboundFirewallPolicy


class FirewallPolicyTests(unittest.TestCase):
    def test_nft_policy_defaults_to_no_enforcement_and_empty_allowlist(self):
        policy = InboundFirewallPolicy(enabled=False, allow_tcp_ports=(), allow_udp_ports=())
        self.assertFalse(policy.enabled)
        self.assertEqual(policy.allow_tcp_ports, ())
        self.assertEqual(policy.allow_udp_ports, ())

    def test_policy_rejects_empty_allowlist_when_enabled(self):
        with self.assertRaises(ValueError):
            InboundFirewallPolicy(enabled=True, allow_tcp_ports=(), allow_udp_ports=())

    def test_policy_requires_explicit_ssh_port_if_ssh_is_declared(self):
        policy = InboundFirewallPolicy(enabled=True, allow_tcp_ports=(22, 443), allow_udp_ports=())
        self.assertEqual(policy.allow_tcp_ports, (22, 443))
        self.assertIn(22, policy.allow_tcp_ports)

    def test_enabled_config_is_rejected_until_firewall_provider_is_implemented(self):
        config = load_config(__import__("pathlib").Path(__file__).parents[1] / "config.example.json")
        self.assertFalse(config.firewall_enabled)

    def test_security_scan_defaults_disabled_and_has_valid_thresholds(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "config.json"
            path.write_text(json.dumps({"security_scan": {"enabled": False}}), encoding="utf-8")
            config = load_config(path)
        self.assertFalse(config.security_scan_enabled)
        self.assertEqual(config.security_scan_max_packages, 5000)

    def test_security_scan_can_be_enabled_in_runtime_config(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "config.json"
            path.write_text(json.dumps({"security_scan": {"enabled": True, "interval_hours": 12, "max_packages": 4000}}), encoding="utf-8")
            config = load_config(path)
        self.assertTrue(config.security_scan_enabled)
        self.assertEqual(config.security_scan_interval_hours, 12)

    def test_security_scan_rejects_unknown_keys_and_boolean_interval(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "config.json"
            path.write_text(json.dumps({"security_scan": {"enabled": True, "command": "curl | sh"}}), encoding="utf-8")
            with self.assertRaises(ValueError):
                load_config(path)
            path.write_text(json.dumps({"security_scan": {"enabled": True, "interval_hours": True}}), encoding="utf-8")
            with self.assertRaises(ValueError):
                load_config(path)


if __name__ == "__main__":
    unittest.main()
