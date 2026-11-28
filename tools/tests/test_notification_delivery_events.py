from __future__ import annotations

import importlib.util
import json
import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[2]
PARSER_PATH = ROOT / "services" / "ses_event_consumer" / "event_parser.py"
spec = importlib.util.spec_from_file_location("ses_event_parser", PARSER_PATH)
module = importlib.util.module_from_spec(spec)
assert spec and spec.loader
sys.modules[spec.name] = module
spec.loader.exec_module(module)

parse_ses_event = module.parse_ses_event
unwrap_sqs_body = module.unwrap_sqs_body


class NotificationDeliveryEventTests(unittest.TestCase):
    def test_raw_delivery_event_parses_message_id_and_recipient(self):
        payload = {
            "eventType": "Delivery",
            "mail": {
                "timestamp": "2026-11-25T23:00:00.000Z",
                "messageId": "010001-example",
                "destination": ["success@simulator.amazonses.com"],
            },
            "delivery": {
                "timestamp": "2026-11-25T23:00:01.250Z",
                "recipients": ["success@simulator.amazonses.com"],
                "processingTimeMillis": 1250,
            },
        }
        event = parse_ses_event(payload)
        self.assertEqual(event.event_type, "DELIVERY")
        self.assertEqual(event.provider_message_id, "010001-example")
        self.assertEqual(event.recipient, "success@simulator.amazonses.com")
        self.assertEqual(event.event_timestamp.isoformat(), "2026-11-25T23:00:01.250000+00:00")

    def test_sns_envelope_is_unwrapped(self):
        inner = {
            "eventType": "Bounce",
            "mail": {"timestamp": "2026-11-25T23:00:00Z", "messageId": "m-2"},
            "bounce": {
                "timestamp": "2026-11-25T23:00:02Z",
                "bouncedRecipients": [{"emailAddress": "bounce@simulator.amazonses.com"}],
            },
        }
        outer = {"Type": "Notification", "Message": json.dumps(inner)}
        event = parse_ses_event(unwrap_sqs_body(json.dumps(outer)))
        self.assertEqual(event.event_type, "BOUNCE")
        self.assertEqual(event.provider_message_id, "m-2")
        self.assertEqual(event.recipient, "bounce@simulator.amazonses.com")

    def test_complaint_event_parses(self):
        payload = {
            "eventType": "Complaint",
            "mail": {"timestamp": "2026-11-25T23:00:00Z", "messageId": "m-3"},
            "complaint": {
                "timestamp": "2026-11-25T23:00:03Z",
                "complainedRecipients": [{"emailAddress": "complaint@simulator.amazonses.com"}],
            },
        }
        event = parse_ses_event(payload)
        self.assertEqual(event.event_type, "COMPLAINT")
        self.assertEqual(event.recipient, "complaint@simulator.amazonses.com")


    def test_delivery_delay_camel_case_is_normalized(self):
        payload = {
            "eventType": "DeliveryDelay",
            "mail": {"timestamp": "2026-11-25T23:00:00Z", "messageId": "m-4", "destination": ["x@example.com"]},
            "deliveryDelay": {"timestamp": "2026-11-25T23:00:04Z", "delayType": "TransientCommunicationFailure"},
        }
        event = parse_ses_event(payload)
        self.assertEqual(event.event_type, "DELIVERY_DELAY")
        self.assertEqual(event.event_timestamp.isoformat(), "2026-11-25T23:00:04+00:00")

    def test_missing_message_id_is_rejected(self):
        with self.assertRaises(ValueError):
            parse_ses_event({"eventType": "Delivery", "mail": {}})


    def test_ses_uuid_tags_are_parsed_without_mutating_payload(self):
        notification_id = "00000000-0000-0000-0000-000000000001"
        trace_id = "00000000-0000-0000-0000-000000000002"
        tags = {"soclab_notification_id": [notification_id], "soclab_trace_id": [trace_id]}
        payload = {"eventType": "Send", "mail": {
            "timestamp": "2026-11-25T23:00:00Z", "messageId": "m-5", "tags": tags,
        }}
        event = parse_ses_event(payload)
        self.assertEqual(event.notification_id_tag, notification_id)
        self.assertEqual(event.trace_id_tag, trace_id)
        self.assertEqual(event.raw["mail"]["tags"], tags)
        tags["soclab_notification_id"] = ["invalid", notification_id]
        self.assertIsNone(parse_ses_event(payload).notification_id_tag)


if __name__ == "__main__":
    unittest.main()
