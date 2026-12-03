"""Unit tests for DLP patterns, masking, Luhn, and filters.

Run from the project root:  python3 -m unittest discover -s tests -v
"""

import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from dlp.patterns import luhn_valid, mask, find_matches
from dlp.filters import load_allowlist, is_allowed, ext_allowed
from dlp.scanner import scan_path


class TestLuhn(unittest.TestCase):
    def test_valid_visa_test_number(self):
        self.assertTrue(luhn_valid("4111-1111-1111-1111"))

    def test_invalid_number(self):
        self.assertFalse(luhn_valid("4111-1111-1111-1112"))

    def test_short_number(self):
        self.assertFalse(luhn_valid("1234"))


class TestMask(unittest.TestCase):
    def test_keeps_last_four(self):
        self.assertEqual(mask("123-45-6789"), "*******6789")

    def test_short_value(self):
        self.assertEqual(mask("abc"), "***")


class TestPatterns(unittest.TestCase):
    def test_ssn_found(self):
        matches = find_matches("SSN: 123-45-6789")
        self.assertTrue(any(m["pattern"] == "ssn" for m in matches))

    def test_invalid_card_skipped(self):
        matches = find_matches("Card: 4111-1111-1111-1112")
        self.assertFalse(any(m["pattern"] == "credit_card"
                             for m in matches))

    def test_valid_card_found(self):
        matches = find_matches("Card: 4111-1111-1111-1111")
        self.assertTrue(any(m["pattern"] == "credit_card"
                            for m in matches))

    def test_raw_value_not_in_output(self):
        matches = find_matches("SSN: 123-45-6789")
        self.assertNotIn("123-45-6789",
                         str([m["value"] for m in matches]))

    def test_clean_text(self):
        self.assertEqual(find_matches("nothing sensitive here"), [])


class TestFilters(unittest.TestCase):
    def test_ext_allowed(self):
        self.assertTrue(ext_allowed("a.txt", {"txt"}, None))
        self.assertFalse(ext_allowed("a.log", {"txt"}, None))
        self.assertFalse(ext_allowed("a.log", None, {"log"}))

    def test_allowlist(self):
        patterns = load_allowlist(
            os.path.join(os.path.dirname(os.path.dirname(
                os.path.abspath(__file__))), "samples", "allowlist.txt"))
        self.assertTrue(is_allowed("jane.doe@acme.example", patterns))
        self.assertFalse(is_allowed("other@acme.example", patterns))


class TestScanner(unittest.TestCase):
    def test_leaky_sample(self):
        base = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        findings = scan_path(os.path.join(base, "samples", "leaky.txt"))
        names = {f["pattern"] for f in findings}
        self.assertIn("ssn", names)
        self.assertIn("credit_card", names)
        self.assertNotIn("_raw", str(findings))

    def test_clean_sample(self):
        base = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        findings = scan_path(os.path.join(base, "samples", "clean.txt"))
        self.assertEqual(findings, [])


if __name__ == "__main__":
    unittest.main()
