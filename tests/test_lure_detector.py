import json
import unittest
from pathlib import Path

from lure_detector import T1566, T1656, analyze_message


SAMPLE = json.loads(
    (Path(__file__).resolve().parent.parent / "samples" / "messages.json")
    .read_text(encoding="utf-8")
)
MESSAGES = {message["id"]: message for message in SAMPLE}


class LureDetectorTests(unittest.TestCase):
    def test_normal_email_scores_zero(self):
        self.assertEqual(analyze_message(MESSAGES["MSG-1"])["score"], 0)

    def test_real_invoice_is_only_low(self):
        self.assertEqual(analyze_message(MESSAGES["MSG-2"])["severity"], "low")

    def test_bank_change_with_reply_to_mismatch_is_critical(self):
        finding = analyze_message(MESSAGES["MSG-3"])
        self.assertEqual(finding["severity"], "critical")
        self.assertIn(T1566, finding["mitre"])
        self.assertIn(T1656, finding["mitre"])

    def test_gift_card_request_is_high_or_worse(self):
        finding = analyze_message(MESSAGES["MSG-4"])
        self.assertIn(finding["severity"], ("high", "critical"))


if __name__ == "__main__":
    unittest.main()
