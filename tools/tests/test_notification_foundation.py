from __future__ import annotations

import importlib.util
import pathlib
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[2]
SERVICE = ROOT / "services" / "notification_gateway"


def load(name: str, path: pathlib.Path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    assert spec and spec.loader
    spec.loader.exec_module(module)
    return module


policy = load("notification_policy", SERVICE / "policy.py")
template = load("notification_template", SERVICE / "template.py")


class NotificationFoundationTests(unittest.TestCase):
    def test_high_meets_default_policy(self):
        self.assertTrue(policy.should_notify("HIGH", "HIGH"))
        self.assertTrue(policy.should_notify("CRITICAL", "HIGH"))

    def test_medium_is_suppressed_by_high_policy(self):
        self.assertFalse(policy.should_notify("MEDIUM", "HIGH"))
        self.assertFalse(policy.should_notify("LOW", "HIGH"))

    def test_template_preserves_traceability_and_lab_scope(self):
        subject, body = template.render_alert_email({
            "priority": "HIGH",
            "ioc": "203.0.113.77",
            "trace_id": "trace-test-001",
            "wazuh_rule_id": "5710",
        })
        self.assertIn("[HIGH]", subject)
        self.assertIn("203.0.113.77", subject)
        self.assertIn("trace-test-001", body)
        self.assertIn("5710", body)
        self.assertIn("Laboratory evidence only", body)


if __name__ == "__main__":
    unittest.main()
