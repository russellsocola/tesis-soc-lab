from __future__ import annotations

import importlib.util
import pathlib
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[2]
MODULE_PATH = ROOT / "tools" / "priority_notification_bridge.py"
spec = importlib.util.spec_from_file_location("priority_notification_bridge", MODULE_PATH)
module = importlib.util.module_from_spec(spec)
assert spec and spec.loader
spec.loader.exec_module(module)


class PriorityNotificationBridgeTests(unittest.TestCase):
    def test_flat_priority_payload_maps_traceability(self):
        event = {
            "priority_result_id": "pr-1",
            "trace_id": "trace-1",
            "priority_level": "HIGH",
            "priority_score": 78.8645,
            "ioc": "203.0.113.77",
            "wazuh_rule_id": "5710",
            "wazuh_rule_description": "sshd invalid user",
            "rf_probability": 0.81,
            "mbk_cluster": 2,
            "mbk_distance": 1.42,
        }
        result = module.map_priority_event(event)
        self.assertEqual(result["trace_id"], "trace-1")
        self.assertEqual(result["priority_result_id"], "pr-1")
        self.assertEqual(result["priority"], "HIGH")
        self.assertEqual(result["ioc"], "203.0.113.77")
        self.assertAlmostEqual(result["priority_score"], 78.8645)
        self.assertEqual(result["metadata"]["source"], "soc.alerts.prioritized")

    def test_nested_payload_is_tolerated(self):
        event = {
            "trace": {"trace_id": "trace-2"},
            "result": {
                "priority_result_id": "pr-2",
                "priority": "CRITICAL",
                "score": "91.5",
            },
            "ioc": {"normalized_value": "198.51.100.44"},
            "signals": {
                "malicious_probability": "0.93",
                "cluster_id": "3",
                "distance_to_centroid": "2.75",
            },
        }
        result = module.map_priority_event(event)
        self.assertEqual(result["trace_id"], "trace-2")
        self.assertEqual(result["priority"], "CRITICAL")
        self.assertEqual(result["ioc"], "198.51.100.44")
        self.assertEqual(result["mbk_cluster"], 3)
        self.assertAlmostEqual(result["rf_probability"], 0.93)

    def test_real_priority_engine_object_extracts_level(self):
        event = {
            "trace_id": "e0eb3ea5-7b57-5590-a505-222520b3f8f6",
            "priority_result_id": "4f5ae535-2e47-5422-bbf9-8931c8bb93b0",
            "priority": {
                "score": 78.9009,
                "level": "HIGH",
                "policy_version": "priority-0.1.0-engineering",
                "validation_status": "NOT_FOR_RESEARCH_CLAIMS",
            },
            "priority_score": 78.9009,
            "ioc": "203.0.113.31",
            "rf_probability": 0.986458,
            "mbk_cluster": 0,
            "mbk_distance": 4.02353819,
        }
        result = module.map_priority_event(event)
        self.assertEqual(result["priority"], "HIGH")
        self.assertAlmostEqual(result["priority_score"], 78.9009)
        self.assertEqual(result["trace_id"], event["trace_id"])

    def test_missing_trace_id_is_rejected(self):
        with self.assertRaises(ValueError):
            module.map_priority_event({"priority": "HIGH"})


if __name__ == "__main__":
    unittest.main()
