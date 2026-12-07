import unittest
from serverroamer.adversarial_lab import evaluate

class CampaignTests(unittest.TestCase):
    def test_report(self):
        report=evaluate()
        self.assertEqual(len(report['results']),12)
        self.assertEqual(report['counts']['pass'],8)
        self.assertEqual(report['counts']['not_tested'],4)
        self.assertEqual(report['live_attacks_executed'],0)
