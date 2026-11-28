import importlib.util
import json
from pathlib import Path
import sys
import unittest
from unittest.mock import Mock, patch


SERVICE = Path(__file__).resolve().parents[2] / "services" / "ses_event_consumer"
VALIDATION_MESSAGE = "Successfully validated SNS topic for Amazon SES event publishing."


class SesConsumerControlTests(unittest.TestCase):
    def setUp(self):
        self.sqs = Mock()
        session = Mock()
        session.client.return_value = self.sqs
        spec = importlib.util.spec_from_file_location("ses_consumer_under_test", SERVICE / "consumer.py")
        self.consumer = importlib.util.module_from_spec(spec)
        with patch.object(sys, "path", [str(SERVICE), *sys.path]), patch.dict(sys.modules, {
            "boto3": Mock(Session=Mock(return_value=session)),
            "psycopg": Mock(),
            "psycopg.rows": Mock(),
        }):
            spec.loader.exec_module(self.consumer)
        self.consumer.QUEUE_URL = "https://example.invalid/lab"
        self.consumer.persist_event = Mock(return_value=True)

    def consume(self, body):
        self.sqs.receive_message.side_effect = [
            {"Messages": [{"Body": body, "MessageId": "test-sqs-id", "ReceiptHandle": "receipt"}]},
            KeyboardInterrupt(),
        ]
        self.consumer.main()

    def assert_acknowledged(self):
        self.sqs.delete_message.assert_called_once_with(
            QueueUrl=self.consumer.QUEUE_URL, ReceiptHandle="receipt"
        )

    def test_validation_message_is_logged_as_control_before_ack(self):
        with self.assertLogs(self.consumer.LOG, level="INFO") as logs:
            def check_logged_before_ack(**kwargs):
                self.assertTrue(any("CONTROL_MESSAGE_IGNORED" in line for line in logs.output))

            self.sqs.delete_message.side_effect = check_logged_before_ack
            self.consume("  " + VALIDATION_MESSAGE + "\n")
        self.assert_acknowledged()

    def test_validation_message_never_reaches_persistence(self):
        self.consume(VALIDATION_MESSAGE)
        self.consumer.persist_event.assert_not_called()
        self.assert_acknowledged()

    def test_valid_ses_json_is_persisted_and_acknowledged(self):
        self.consume(json.dumps({
            "eventType": "Send",
            "mail": {"messageId": "ses-message", "timestamp": "2026-11-28T00:00:00Z"},
        }))
        self.consumer.persist_event.assert_called_once()
        event = self.consumer.persist_event.call_args.args[0]
        self.assertEqual((event.event_type, event.provider_message_id), ("SEND", "ses-message"))
        self.assert_acknowledged()

    def test_unknown_invalid_json_is_left_for_retry(self):
        with self.assertLogs(self.consumer.LOG, level="ERROR") as logs:
            self.consume('{"eventType":' + VALIDATION_MESSAGE)
        self.assertTrue(any("leaving it for retry" in line for line in logs.output))
        self.consumer.persist_event.assert_not_called()
        self.sqs.delete_message.assert_not_called()
