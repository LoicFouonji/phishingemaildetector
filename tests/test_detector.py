import unittest

from src.detector import analyze_email


class DetectorTests(unittest.TestCase):
    def test_flags_suspicious_email(self):
        text = """From: Security Team <alerts@paypa1-support.com>
Subject: Urgent action required

Dear Customer,
Your account suspended. Verify now and click here: http://fake.example/verify
Please send your one-time code immediately.
"""
        result = analyze_email(text)
        self.assertEqual(result["severity"], "high")
        self.assertGreaterEqual(result["risk_score"], 75)

    def test_low_risk_email(self):
        text = """From: Ops Team <ops@github.com>
Subject: Weekly engineering update

Hi team,
Here are sprint updates and next week priorities.
"""
        result = analyze_email(text)
        self.assertEqual(result["severity"], "low")

    def test_detects_links(self):
        text = """From: x@y.com
Subject: check

http://one.example and https://two.example
"""
        result = analyze_email(text)
        self.assertEqual(result["url_count"], 2)


if __name__ == "__main__":
    unittest.main()
