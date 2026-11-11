import unittest

from ioc_utils import extract_iocs, normalize_domain, normalize_ip, normalize_url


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
        got = {(x.ioc_type, x.normalized_value) for x in extract_iocs(envelope)}
        self.assertIn(("ipv4", "203.0.113.10"), got)
        self.assertIn(("url", "https://example.com/path"), got)
        self.assertEqual(sum(1 for x in got if x == ("ipv4", "203.0.113.10")), 1)
        ip = next(x for x in extract_iocs(envelope) if x.ioc_type == "ipv4")
        self.assertEqual(ip.extraction_method, "structured:data.srcip")


if __name__ == "__main__":
    unittest.main()
