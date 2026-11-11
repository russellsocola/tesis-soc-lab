import tempfile
import unittest
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from dataset_curator import normalize_excel_label, valid_ip, parse_iso


class CuratorTests(unittest.TestCase):
    def test_labels(self):
        self.assertEqual(normalize_excel_label("Malicioso"), "MALICIOUS")
        self.assertEqual(normalize_excel_label("Maliciosa"), "MALICIOUS")
        self.assertEqual(normalize_excel_label("No Maliciosa"), "BENIGN")
        self.assertEqual(normalize_excel_label("a evaluar"), "REVIEW")

    def test_ip(self):
        self.assertTrue(valid_ip("203.0.113.10"))
        self.assertFalse(valid_ip("999.1.1.1"))

    def test_iso(self):
        self.assertIsNotNone(parse_iso("2025-09-04T19:17:02+00:00"))
        self.assertIsNone(parse_iso(""))


if __name__ == "__main__":
    unittest.main()
