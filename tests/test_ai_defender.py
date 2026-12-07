import unittest

from serverroamer.ai_defender import validate_decision


class DefenderTests(unittest.TestCase):

    def setUp(self):
        self.decision = {
            "schema_version": 1,
            "severity": "high",
            "confidence": 0.9,
            "action": "investigate",
            "reason": "Repeated authentication failures",
            "evidence_ids": ["event-1"],
        }

    def test_valid_decision(self):
        result = validate_decision(self.decision, ["event-1"])
        self.assertEqual(result["mode"], "advisory")
        self.assertFalse(result["execution_authorized"])

    def test_unauthorized_action(self):
        self.decision["action"] = "execute_shell"
        with self.assertRaises(ValueError):
            validate_decision(self.decision, ["event-1"])

    def test_fabricated_evidence(self):
        with self.assertRaises(ValueError):
            validate_decision(self.decision, ["event-2"])

    def test_invalid_confidence(self):
        self.decision["confidence"] = 1.5
        with self.assertRaises(ValueError):
            validate_decision(self.decision, ["event-1"])

    def test_missing_evidence(self):
        self.decision["evidence_ids"] = []
        with self.assertRaises(ValueError):
            validate_decision(self.decision, [])

    def test_block_recommendation_is_advisory(self):
        self.decision["action"] = "recommend_temporary_block"
        result = validate_decision(self.decision, ["event-1"])
        self.assertFalse(result["execution_authorized"])

    def test_invalid_schema(self):
        self.decision["schema_version"] = True
        with self.assertRaises(ValueError):
            validate_decision(self.decision, ["event-1"])

    def test_duplicate_evidence(self):
        self.decision["evidence_ids"] = ["event-1", "event-1"]
        with self.assertRaises(ValueError):
            validate_decision(self.decision, ["event-1"])


if __name__ == "__main__":
    unittest.main()
