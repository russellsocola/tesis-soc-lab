import unittest
from unittest.mock import patch

from tools import notification_cli as cli


def accepted(age=130, **events):
    return {
        "status": "PROVIDER_ACCEPTED", "age_seconds": age, "dispatch_latency_ms": 10,
        "delivered_at": None, "bounced_at": None, "complained_at": None,
        "delivery_delayed_at": None, "delivery_latency_ms": None, **events,
    }


class NotificationCohortTests(unittest.TestCase):
    def test_pending_request_does_not_reduce_delivery_rate(self):
        result = cli._cohort_metrics([accepted(delivered_at="now"), accepted(age=119)], 120)
        self.assertEqual(result["pending_count"], 1)
        self.assertEqual(result["eligible_count"], 1)
        self.assertEqual(result["observed_count"], 1)
        self.assertEqual(result["delivery_observed_rate_pct"], 100)

    def test_delivery_bounce_and_complaint_are_counted_independently(self):
        result = cli._cohort_metrics([
            accepted(delivered_at="now", complained_at="later", delivery_latency_ms=900),
            accepted(bounced_at="now"),
        ], 120)
        self.assertEqual(result["delivered"], 1)
        self.assertEqual(result["delivery_p95_ms"], 900)
        self.assertEqual(result["delivery_observed_rate_pct"], 50)
        self.assertEqual(result["bounce_observed_rate_pct"], 50)
        self.assertEqual(result["complaint_observed_rate_pct"], 50)

    @patch.object(cli, "merged_env", return_value={})
    def test_empty_small_and_unobserved_samples_cannot_pass(self, _env):
        for rows in ([], [accepted()], [accepted(delivered_at="now", delivery_latency_ms=900)]):
            with self.subTest(rows=rows):
                result = cli._cohort_metrics(rows, 120)
                assessment = cli.evaluate_slo(result, minimum=5)
                self.assertEqual(assessment["overall"], "INSUFFICIENT_DATA")
                self.assertEqual(assessment["checks"]["bounce_rate"]["state"], "INSUFFICIENT_DATA")
                self.assertEqual(assessment["checks"]["complaint_rate"]["state"], "INSUFFICIENT_DATA")
        result = cli._cohort_metrics([accepted()] * 5, 120)
        self.assertIsNone(result["bounce_observed_rate_pct"])
        self.assertIsNone(result["complaint_observed_rate_pct"])

    @patch.object(cli, "merged_env", return_value={})
    def test_observed_complaints_fail_the_provisional_gate(self, _env):
        observed = accepted(delivered_at="now", complained_at="later", delivery_latency_ms=900)
        result = cli._cohort_metrics([observed] * 5, 120)
        assessment = cli.evaluate_slo(result, minimum=5)
        self.assertEqual(assessment["checks"]["delivery_observed"]["state"], "PASS")
        self.assertEqual(assessment["checks"]["complaint_rate"]["state"], "FAIL")
        self.assertEqual(assessment["overall"], "FAIL")
