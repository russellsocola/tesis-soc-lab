import unittest
from workflow import (
    WORKFLOW_VERSION,
    next_status,
    normalize_action,
    closes_case,
)


class WorkflowTests(unittest.TestCase):
    def test_version_is_explicit(self):
        self.assertEqual(WORKFLOW_VERSION, "hitl-0.1.0-lab")

    def test_new_can_be_validated(self):
        self.assertEqual(next_status("NEW", "VALIDATE"), "VALIDATED")

    def test_new_can_be_marked_false_positive(self):
        self.assertEqual(next_status("NEW", "MARK_FALSE_POSITIVE"), "FALSE_POSITIVE")
        self.assertTrue(closes_case("FALSE_POSITIVE"))

    def test_response_request_does_not_execute_soar(self):
        self.assertEqual(next_status("VALIDATED", "REQUEST_RESPONSE"), "RESPONSE_REQUESTED")

    def test_false_positive_requires_reopen(self):
        with self.assertRaises(ValueError):
            next_status("FALSE_POSITIVE", "ESCALATE")
        self.assertEqual(next_status("FALSE_POSITIVE", "REOPEN"), "NEW")

    def test_unknown_action_rejected(self):
        with self.assertRaises(ValueError):
            normalize_action("AUTO_BLOCK")

    def test_repeated_terminal_action_rejected(self):
        with self.assertRaises(ValueError):
            next_status("VALIDATED", "VALIDATE")


if __name__ == "__main__":
    unittest.main()
