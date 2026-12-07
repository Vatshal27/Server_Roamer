import unittest
from serverroamer.http_prevention import Gate, Policy
from serverroamer.prevention_lab import evaluate


class PreventionTests(unittest.TestCase):
    def test_exact_route(self):
        gate = Gate(Policy())
        self.assertEqual(gate.decide('GET','/',[],False)[0],200)
        self.assertEqual(gate.decide('GET','/other',[],False)[0],403)
        self.assertEqual(gate.decide('GET','/?view=summary',[],False)[0],403)

    def test_method_and_body(self):
        gate = Gate(Policy())
        self.assertEqual(gate.decide('POST','/',[],False)[0],405)
        self.assertEqual(gate.decide('GET','/',['1'],False)[0],400)
        self.assertEqual(gate.decide('GET','/',['0','0'],False)[0],400)
        self.assertEqual(gate.decide('GET','/',[],True)[0],400)

    def test_budget_recovery(self):
        now = [0.0]
        gate = Gate(Policy(('/',),1,10),lambda:now[0])
        self.assertEqual(gate.decide('GET','/',[],False)[0],200)
        self.assertEqual(gate.decide('GET','/',[],False)[0],429)
        now[0] = 10.0
        self.assertEqual(gate.decide('GET','/',[],False)[0],200)

    def test_invalid_policy(self):
        for routes in ((), ('http://example.com/',), ('/../',), ('/?q=1',)):
            with self.subTest(routes=routes), self.assertRaises(ValueError):
                Policy(routes)

    def test_live_comparison(self):
        result = evaluate()
        self.assertTrue(result['passed'])
        self.assertEqual(result['policy_violation_prevention_rate'],1.0)
        self.assertEqual(result['benign_control_false_denial_rate'],0.0)
        self.assertIsNone(result['attack_prevention_rate'])
