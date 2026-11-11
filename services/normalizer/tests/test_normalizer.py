import ast
import datetime as dt
import unittest
from pathlib import Path

from ioc_utils import extract_iocs, normalize_domain, normalize_ip, normalize_url, parse_ts


class NormalizerTests(unittest.TestCase):
    def test_ipv4(self):
        self.assertEqual(normalize_ip("203.0.113.10"), ("ipv4", "203.0.113.10"))
        self.assertIsNone(normalize_ip("999.0.0.1"))

    def test_domain(self):
        self.assertEqual(normalize_domain("Example.COM."), "example.com")
        self.assertIsNone(normalize_domain("localhost"))

    def test_url(self):
        self.assertEqual(normalize_url("HTTPS://Example.COM:443/a?b=1#frag"), "https://example.com/a?b=1")

    def test_extract_structured_and_full_log_deduplicates(self):
        envelope = {
            "data": {"srcip": "203.0.113.10"},
            "full_log": "Failed login from 203.0.113.10 and https://EXAMPLE.com/path",
        }
        candidates = extract_iocs(envelope)
        got = {(x.ioc_type, x.normalized_value) for x in candidates}
        self.assertIn(("ipv4", "203.0.113.10"), got)
        self.assertIn(("url", "https://example.com/path"), got)
        self.assertEqual(sum(1 for x in candidates if (x.ioc_type, x.normalized_value) == ("ipv4", "203.0.113.10")), 1)
        ip = next(x for x in candidates if x.ioc_type == "ipv4")
        self.assertEqual(ip.extraction_method, "structured:data.srcip")

    def test_parse_ts_returns_utc_datetime(self):
        value = parse_ts("2026-11-06T21:53:56-05:00")
        self.assertIsNotNone(value.tzinfo)
        self.assertEqual(value.utcoffset(), dt.timedelta(0))
        self.assertTrue(value.isoformat().startswith("2026-11-07T02:53:56"))

    def test_normalizer_imports_parse_ts(self):
        source = (Path(__file__).resolve().parents[1] / "normalizer.py").read_text(encoding="utf-8")
        tree = ast.parse(source)
        imported = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.ImportFrom) and node.module == "ioc_utils":
                imported.update(alias.name for alias in node.names)
        self.assertIn("parse_ts", imported)


if __name__ == "__main__":
    unittest.main()
