import os
import sys
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "detection"))
sys.path.insert(0, os.path.join(ROOT, "monitoring"))

import struts_ognl_detector as det  # noqa: E402
import cert_expiry_checker as cert  # noqa: E402


class DetectorTests(unittest.TestCase):
    def test_normal_content_types_are_clean(self):
        for ct in ["", "application/json", "multipart/form-data; boundary=----abc123",
                   "application/x-www-form-urlencoded"]:
            self.assertEqual(det.classify(ct), [], ct)

    def test_expression_syntax_is_flagged(self):
        self.assertIn("ognl-expression-start", det.classify("%{1+1}"))
        self.assertIn("ognl-member-access", det.classify("%{#_memberAccess}"))

    def test_malformed_header_is_flagged(self):
        self.assertEqual(det.classify("not a media type!!"), ["malformed-content-type"])

    def test_sample_log(self):
        path = os.path.join(ROOT, "sample_data", "access_log.jsonl")
        with open(path, encoding="utf-8") as fh:
            total, hits, bad = det.scan(fh)
        self.assertEqual(total, 8)
        self.assertEqual(bad, 1)
        self.assertEqual({h["src_ip"] for h in hits}, {"192.0.2.66", "192.0.2.99"})
        self.assertEqual(len(hits), 3)


class CertTests(unittest.TestCase):
    def test_levels(self):
        self.assertEqual(cert.level(-1, 30, 7), "EXPIRED")
        self.assertEqual(cert.level(3, 30, 7), "CRITICAL")
        self.assertEqual(cert.level(20, 30, 7), "WARN")
        self.assertEqual(cert.level(200, 30, 7), "OK")


if __name__ == "__main__":
    unittest.main()
