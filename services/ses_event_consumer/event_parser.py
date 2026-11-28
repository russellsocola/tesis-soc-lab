from __future__ import annotations

import json
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any
from uuid import UUID


EVENT_BLOCKS = {
    "SEND": "send",
    "DELIVERY": "delivery",
    "BOUNCE": "bounce",
    "COMPLAINT": "complaint",
    "DELIVERY_DELAY": "deliveryDelay",
    "REJECT": "reject",
    "RENDERING_FAILURE": "failure",
}


@dataclass(frozen=True)
class ParsedSesEvent:
    event_type: str
    provider_message_id: str
    event_timestamp: datetime
    mail_timestamp: datetime | None
    recipient: str | None
    raw: dict[str, Any]
    notification_id_tag: str | None = None
    trace_id_tag: str | None = None


def _parse_timestamp(value: Any) -> datetime | None:
    if not value or not isinstance(value, str):
        return None
    text = value.strip()
    if not text:
        return None
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(text)
    except ValueError:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def unwrap_sqs_body(body: str) -> dict[str, Any]:
    """Accept SNS raw delivery or the normal SNS envelope stored in SQS."""
    outer = json.loads(body)
    if isinstance(outer, dict) and "Message" in outer and isinstance(outer.get("Message"), str):
        inner = json.loads(outer["Message"])
        if not isinstance(inner, dict):
            raise ValueError("SNS Message is not a JSON object")
        return inner
    if not isinstance(outer, dict):
        raise ValueError("SQS body is not a JSON object")
    return outer


def _uuid_tag(tags: Any, name: str) -> str | None:
    values = tags.get(name) if isinstance(tags, dict) else None
    if not isinstance(values, list) or len(values) != 1 or not isinstance(values[0], str):
        return None
    try:
        return str(UUID(values[0]))
    except ValueError:
        return None


def parse_ses_event(payload: dict[str, Any]) -> ParsedSesEvent:
    raw_type = payload.get("eventType") or payload.get("event_type")
    if not raw_type:
        raise ValueError("SES event does not contain eventType")
    raw_text = str(raw_type).strip()
    compact = raw_text.replace(" ", "").replace("_", "").lower()
    special = {
        "deliverydelay": "DELIVERY_DELAY",
        "renderingfailure": "RENDERING_FAILURE",
    }
    event_type = special.get(compact, raw_text.upper().replace(" ", "_"))

    mail = payload.get("mail")
    if not isinstance(mail, dict):
        raise ValueError("SES event does not contain mail object")
    message_id = str(mail.get("messageId") or "").strip()
    if not message_id:
        raise ValueError("SES event does not contain mail.messageId")

    block_name = EVENT_BLOCKS.get(event_type)
    block = payload.get(block_name, {}) if block_name else {}
    if not isinstance(block, dict):
        block = {}

    event_ts = _parse_timestamp(block.get("timestamp"))
    mail_ts = _parse_timestamp(mail.get("timestamp"))
    if event_ts is None:
        if event_type in {"DELIVERY", "BOUNCE", "COMPLAINT", "DELIVERY_DELAY"} or mail_ts is None:
            raise ValueError(f"SES {event_type} event lacks a valid timestamp")
        event_ts = mail_ts

    recipient: str | None = None
    if event_type == "DELIVERY":
        recipients = block.get("recipients")
        if isinstance(recipients, list) and recipients:
            recipient = str(recipients[0])
    elif event_type == "BOUNCE":
        recipients = block.get("bouncedRecipients")
        if isinstance(recipients, list) and recipients and isinstance(recipients[0], dict):
            recipient = str(recipients[0].get("emailAddress") or "") or None
    elif event_type == "COMPLAINT":
        recipients = block.get("complainedRecipients")
        if isinstance(recipients, list) and recipients and isinstance(recipients[0], dict):
            recipient = str(recipients[0].get("emailAddress") or "") or None

    if recipient is None:
        destinations = mail.get("destination")
        if isinstance(destinations, list) and destinations:
            recipient = str(destinations[0])

    return ParsedSesEvent(
        event_type=event_type,
        provider_message_id=message_id,
        event_timestamp=event_ts,
        mail_timestamp=mail_ts,
        recipient=recipient,
        raw=payload,
        notification_id_tag=_uuid_tag(mail.get("tags"), "soclab_notification_id"),
        trace_id_tag=_uuid_tag(mail.get("tags"), "soclab_trace_id"),
    )
