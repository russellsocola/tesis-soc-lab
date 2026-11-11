import unittest
from pathlib import Path
import sys
ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
from tools.tv2_demo import demo_source_ips, source_network_label

class Tv2DemoTests(unittest.TestCase):
    def test_demo_sources_are_documentation_ranges(self):
        for ip in demo_source_ips(12):
            self.assertTrue(source_network_label(ip).startswith("TEST-NET-"))

    def test_source_pool_is_unique(self):
        ips = demo_source_ips(12)
        self.assertEqual(len(ips), len(set(ips)))

    def test_rejects_excess_sources(self):
        with self.assertRaises(ValueError):
            demo_source_ips(13)

if __name__ == '__main__':
    unittest.main()
