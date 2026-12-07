import unittest
from unittest.mock import patch
from serverroamer import defensive_checks
from serverroamer.adversarial_lab import evaluate

class DefensiveChecksTests(unittest.TestCase):
    def test_permissions(self):
        self.assertTrue(defensive_checks.access_permissions()[0])

    def test_process(self):
        self.assertTrue(defensive_checks.process_inventory()[0])

    def test_campaign_reports_unavailable_firewall(self):
        with patch.object(defensive_checks, 'firewall_recovery', side_effect=RuntimeError('unavailable')), patch.object(defensive_checks, 'network_inventory', return_value=(True, {'fixture': True})):
            report = evaluate(live_checks=True)
        rows = {r['objective']: r for r in report['results']}
        self.assertEqual(rows['firewall_recovery']['status'], 'not_tested')
        self.assertEqual(rows['command_injection']['status'], 'pass')
        self.assertEqual(rows['process_activity']['status'], 'pass')
        self.assertEqual(report['live_attacks_executed'], 0)
