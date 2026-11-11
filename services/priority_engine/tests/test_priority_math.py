from __future__ import annotations

import datetime as dt
import json
import unittest
from pathlib import Path

from priority_math import (
    compute_priority,
    freshness_signal,
    frequency_signal,
    normalize_wazuh_level,
    priority_level,
    validate_policy,
)

ROOT = Path(__file__).resolve().parents[1]
POLICY = json.loads((ROOT / "policy.json").read_text(encoding="utf-8"))
UTC = dt.timezone.utc


class PriorityMathTests(unittest.TestCase):
    def test_policy_weights_sum_to_one(self):
        validate_policy(POLICY)
        self.assertAlmostEqual(sum(POLICY["weights"].values()), 1.0)

    def test_wazuh_normalization_uses_official_0_16_range(self):
        self.assertEqual(normalize_wazuh_level(0, 16), 0.0)
        self.assertAlmostEqual(normalize_wazuh_level(5, 16), 0.3125)
        self.assertEqual(normalize_wazuh_level(16, 16), 1.0)
        self.assertEqual(normalize_wazuh_level(99, 16), 1.0)

    def test_freshness_is_remaining_validity_fraction(self):
        last_seen = dt.datetime(2026, 11, 7, 10, 0, tzinfo=UTC)
        valid_until = last_seen + dt.timedelta(hours=24)
        halfway = last_seen + dt.timedelta(hours=12)
        self.assertEqual(freshness_signal(last_seen, valid_until, last_seen, "ACTIVE"), 1.0)
        self.assertAlmostEqual(freshness_signal(last_seen, valid_until, halfway, "ACTIVE"), 0.5)
        self.assertEqual(freshness_signal(last_seen, valid_until, valid_until, "ACTIVE"), 0.0)
        self.assertEqual(freshness_signal(last_seen, valid_until, halfway, "WHITELISTED"), 0.0)

    def test_frequency_saturates_at_configured_observations(self):
        self.assertAlmostEqual(frequency_signal(1, 5), 0.2)
        self.assertEqual(frequency_signal(5, 5), 1.0)
        self.assertEqual(frequency_signal(50, 5), 1.0)

    def test_priority_thresholds(self):
        t = POLICY["thresholds"]
        self.assertEqual(priority_level(39.99, t), "LOW")
        self.assertEqual(priority_level(40, t), "MEDIUM")
        self.assertEqual(priority_level(60, t), "HIGH")
        self.assertEqual(priority_level(80, t), "CRITICAL")

    def test_score_is_sum_of_explainable_components(self):
        result = compute_priority(
            wazuh_level=5,
            rf_probability=0.826058,
            mbk_anomaly_signal=0.55515815,
            freshness=1.0,
            frequency=0.2,
            ioc_status="ACTIVE",
            policy=POLICY,
        )
        self.assertAlmostEqual(result["score"], round(sum(result["component_points"].values()), 4), places=4)
        self.assertEqual(result["level"], "HIGH")
        self.assertIsNone(result["override_applied"])

    def test_whitelisted_status_caps_score(self):
        result = compute_priority(
            wazuh_level=16,
            rf_probability=1.0,
            mbk_anomaly_signal=1.0,
            freshness=0.0,
            frequency=1.0,
            ioc_status="WHITELISTED",
            policy=POLICY,
        )
        self.assertEqual(result["score"], 20.0)
        self.assertEqual(result["level"], "LOW")
        self.assertIsNotNone(result["override_applied"])


if __name__ == "__main__":
    unittest.main()
