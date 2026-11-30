import unittest
import uuid

from soar_policy import (
    ACTION_TEMP_BLOCK_IP,
    MAX_TTL_SECONDS,
    MIN_TTL_SECONDS,
    SOAR_POLICY_VERSION,
    build_audit_payload,
    build_shuffle_payload,
    normalize_mode,
    normalize_response_action,
    validate_target,
    validate_ttl,
)


class SoarPolicyTests(unittest.TestCase):
    def test_default_mode_is_lab_simulator(self):
        self.assertEqual(normalize_mode(None), "LAB_SIMULATOR")

    def test_shuffle_mode_is_explicit(self):
        self.assertEqual(normalize_mode("shuffle_webhook"), "SHUFFLE_WEBHOOK")

    def test_unknown_mode_rejected(self):
        with self.assertRaises(ValueError):
            normalize_mode("AUTO_BLOCK")

    def test_only_temporary_block_ip_is_allowed(self):
        self.assertEqual(normalize_response_action(None), ACTION_TEMP_BLOCK_IP)
        with self.assertRaises(ValueError):
            normalize_response_action("PERMANENT_BLOCK")

    def test_ttl_is_bounded(self):
        self.assertEqual(validate_ttl(MIN_TTL_SECONDS), MIN_TTL_SECONDS)
        self.assertEqual(validate_ttl(MAX_TTL_SECONDS), MAX_TTL_SECONDS)
        with self.assertRaises(ValueError):
            validate_ttl(MIN_TTL_SECONDS - 1)
        with self.assertRaises(ValueError):
            validate_ttl(MAX_TTL_SECONDS + 1)

    def test_target_is_ipv4_only(self):
        self.assertEqual(validate_target("ipv4", "203.0.113.9"), "203.0.113.9")
        with self.assertRaises(ValueError):
            validate_target("domain", "example.org")

    def test_shuffle_payload_preserves_human_approval(self):
        row = {
            "request_id": uuid.uuid4(),
            "priority_result_id": uuid.uuid4(),
            "trace_id": uuid.uuid4(),
            "ioc_id": uuid.uuid4(),
            "requested_by_action_id": uuid.uuid4(),
            "analyst_alias": "analyst-lab",
            "approval_workflow_version": "hitl-0.1.0-lab",
            "requested_action": ACTION_TEMP_BLOCK_IP,
            "target_type": "ipv4",
            "target_value": "203.0.113.9",
            "requested_ttl_seconds": 300,
        }
        audit = build_audit_payload(row)
        payload = build_shuffle_payload(audit, "http://callback/api", "token")
        self.assertNotIn("callback", audit)
        self.assertEqual(payload["soar_policy_version"], SOAR_POLICY_VERSION)
        self.assertEqual(payload["approval"]["source"], "HUMAN_IN_THE_LOOP")
        self.assertEqual(payload["approval"]["analyst_alias"], "analyst-lab")
        self.assertTrue(payload["response"]["temporary"])
        self.assertEqual(payload["callback"]["token"], "token")


if __name__ == "__main__":
    unittest.main()
