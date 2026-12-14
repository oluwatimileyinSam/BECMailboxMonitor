import json
import unittest
from pathlib import Path

from rule_detector import T1114_003, T1564_008, analyze_rule, rule_fingerprint


SAMPLE = json.loads(
    (Path(__file__).resolve().parent.parent / "samples" / "inbox_rules.json")
    .read_text(encoding="utf-8")
)
RULES = {rule["id"]: rule for rule in SAMPLE["rules"]}


def analyze(rule_id):
    return analyze_rule(RULES[rule_id], SAMPLE["mailbox"], SAMPLE["folders"])


class RuleDetectorTests(unittest.TestCase):
    def test_normal_rule_is_not_an_alert(self):
        finding = analyze("RULE-1")
        self.assertEqual(finding["severity"], "info")
        self.assertEqual(finding["mitre"], [])

    def test_classic_bec_rule_is_critical(self):
        finding = analyze("RULE-2")
        self.assertEqual(finding["severity"], "critical")
        self.assertIn(T1114_003, finding["mitre"])
        self.assertIn(T1564_008, finding["mitre"])

    def test_deleting_security_alerts_is_high(self):
        finding = analyze("RULE-3")
        self.assertIn(finding["severity"], ("high", "critical"))
        self.assertIn(T1564_008, finding["mitre"])

    def test_internal_forward_is_medium(self):
        finding = analyze("RULE-4")
        self.assertEqual(finding["severity"], "medium")
        self.assertIn(T1114_003, finding["mitre"])

    def test_fingerprint_changes_when_rule_changes(self):
        rule = dict(RULES["RULE-1"])
        before = rule_fingerprint(rule)
        rule["actions"] = {"delete": True}
        self.assertNotEqual(before, rule_fingerprint(rule))


if __name__ == "__main__":
    unittest.main()
