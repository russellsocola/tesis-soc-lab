import unittest

from feature_extractor import FEATURE_NAMES, FEATURE_SCHEMA_VERSION, extract_feature_dict, extract_feature_vector, shannon_entropy


class FeatureTests(unittest.TestCase):
    def test_ipv4_documentation_semantics(self):
        msg = {
            "ioc": {"type": "ipv4", "normalized_value": "203.0.113.10", "observation_count": 2},
            "provenance": {"rule_level": 5},
        }
        d = extract_feature_dict(msg)
        self.assertEqual(FEATURE_SCHEMA_VERSION, "0.4.1")
        self.assertEqual(d["type_ipv4"], 1.0)
        self.assertEqual(d["dot_count"], 3.0)
        self.assertEqual(d["rule_level"], 5.0)
        self.assertEqual(d["observation_count"], 2.0)
        self.assertEqual(d["domain_label_count"], 0.0)
        self.assertEqual(d["ipv4_is_rfc1918"], 0.0)
        self.assertEqual(d["ipv4_is_documentation"], 1.0)
        self.assertEqual(d["ipv4_is_global"], 0.0)
        self.assertEqual(len(extract_feature_vector(msg)), len(FEATURE_NAMES))

    def test_ipv4_rfc1918_semantics(self):
        msg = {
            "ioc": {"type": "ipv4", "normalized_value": "192.168.10.5", "observation_count": 1},
            "provenance": {"rule_level": 2},
        }
        d = extract_feature_dict(msg)
        self.assertEqual(d["ipv4_is_rfc1918"], 1.0)
        self.assertEqual(d["ipv4_is_documentation"], 0.0)
        self.assertEqual(d["ipv4_is_global"], 0.0)
        self.assertEqual(d["domain_label_count"], 0.0)

    def test_ipv4_special_ranges(self):
        loop = {"ioc": {"type": "ipv4", "normalized_value": "127.0.0.1"}, "provenance": {}}
        multicast = {"ioc": {"type": "ipv4", "normalized_value": "224.0.0.1"}, "provenance": {}}
        self.assertEqual(extract_feature_dict(loop)["ipv4_is_loopback"], 1.0)
        self.assertEqual(extract_feature_dict(multicast)["ipv4_is_multicast"], 1.0)

    def test_domain_features(self):
        msg = {
            "ioc": {"type": "domain", "normalized_value": "sub.example.com", "observation_count": 1},
            "provenance": {"rule_level": 3},
        }
        d = extract_feature_dict(msg)
        self.assertEqual(d["type_domain"], 1.0)
        self.assertEqual(d["domain_label_count"], 3.0)
        self.assertEqual(d["ipv4_is_rfc1918"], 0.0)
        self.assertEqual(d["ipv4_is_documentation"], 0.0)

    def test_url_features(self):
        msg = {
            "ioc": {"type": "url", "normalized_value": "https://example.com/a/b?x=1&y=2", "observation_count": 1},
            "provenance": {"rule_level": 3},
        }
        d = extract_feature_dict(msg)
        self.assertEqual(d["type_url"], 1.0)
        self.assertEqual(d["url_path_depth"], 2.0)
        self.assertEqual(d["url_query_param_count"], 2.0)
        self.assertEqual(d["domain_label_count"], 2.0)

    def test_entropy(self):
        self.assertEqual(shannon_entropy(""), 0.0)
        self.assertGreater(shannon_entropy("abc123"), 0.0)

    def test_feature_order_is_stable(self):
        self.assertEqual(FEATURE_NAMES[0:4], ["type_ipv4", "type_ipv6", "type_domain", "type_url"])
        self.assertEqual(FEATURE_NAMES[-2:], ["rule_level", "observation_count"])
        self.assertEqual(len(FEATURE_NAMES), 28)


if __name__ == "__main__":
    unittest.main()
