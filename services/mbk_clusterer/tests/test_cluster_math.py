from __future__ import annotations

import hashlib
import pathlib
import unittest

from cluster_math import anomaly_signal, euclidean_distance
from feature_extractor import FEATURE_NAMES, FEATURE_SCHEMA_VERSION


class ClusterMathTests(unittest.TestCase):
    def test_feature_schema_is_frozen_041(self):
        self.assertEqual(FEATURE_SCHEMA_VERSION, "0.4.1")
        self.assertEqual(len(FEATURE_NAMES), 28)

    def test_euclidean_distance(self):
        self.assertAlmostEqual(euclidean_distance([0, 0], [3, 4]), 5.0)

    def test_anomaly_signal_is_bounded(self):
        self.assertEqual(anomaly_signal(0, 10), 0.0)
        self.assertAlmostEqual(anomaly_signal(5, 10), 0.5)
        self.assertEqual(anomaly_signal(20, 10), 1.0)

    def test_anomaly_signal_is_not_probability(self):
        # A degenerate reference is handled deterministically; this function is a distance ratio, not probability calibration.
        self.assertEqual(anomaly_signal(0, 0), 0.0)
        self.assertEqual(anomaly_signal(1, 0), 1.0)

    def test_feature_extractor_copy_matches_rf(self):
        here = pathlib.Path(__file__).resolve().parents[1] / "feature_extractor.py"
        rf = pathlib.Path(__file__).resolve().parents[2] / "ml_scorer" / "feature_extractor.py"
        self.assertEqual(hashlib.sha256(here.read_bytes()).hexdigest(), hashlib.sha256(rf.read_bytes()).hexdigest())


if __name__ == "__main__":
    unittest.main()
