from __future__ import annotations

import hashlib
import json
import logging
import os
import time
import uuid
from contextlib import contextmanager
from typing import Iterator

import boto3
import psycopg
from psycopg.rows import dict_row

from event_parser import ParsedSesEvent, parse_ses_event, unwrap_sqs_body

logging.basicConfig(level=os.getenv("LOG_LEVEL", "INFO"))
LOG = logging.getLogger("ses-event-consumer")
SES_VALIDATION_MESSAGE = "Successfully validated SNS topic for Amazon SES event publishing."

REGION = os.getenv("AWS_REGION") or os.getenv("AWS_DEFAULT_REGION") or "us-east-1"
PROFILE = os.getenv("AWS_PROFILE") or None
QUEUE_URL = os.getenv("SES_EVENT_QUEUE_URL", "").strip()
WAIT_SECONDS = max(1, min(int(os.getenv("SES_EVENT_WAIT_SECONDS", "20")), 20))
VISIBILITY_TIMEOUT = max(30, int(os.getenv("SES_EVENT_VISIBILITY_TIMEOUT", "60")))


def _conninfo() -> str:
    return (
        f"host={os.getenv('POSTGRES_HOST', 'postgres')} "
        f"port={os.getenv('POSTGRES_PORT', '5432')} "
        f"dbname={os.getenv('POSTGRES_DB', 'soclab')} "
        f"user={os.getenv('POSTGRES_USER', 'soclab')} "
        f"password={os.getenv('POSTGRES_PASSWORD', 'soclab_dev_only')}"
    )


@contextmanager
def connection() -> Iterator[psycopg.Connection]:
    with psycopg.connect(_conninfo(), row_factory=dict_row) as conn:
        yield conn


def _event_hash(event: ParsedSesEvent) -> str:
    canonical = json.dumps(event.raw, sort_keys=True, separators=(",", ":"), default=str)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def persist_event(event: ParsedSesEvent) -> bool:
    event_hash = _event_hash(event)
    with connection() as conn:
        with conn.cursor() as cur:
            cur.execute(
                """
                INSERT INTO notification_delivery_events
                    (event_id, provider_message_id, event_type, event_timestamp,
                     recipient_address, event_hash, payload_json)
                VALUES (%s,%s,%s,%s,%s,%s,%s::jsonb)
                ON CONFLICT (event_hash) DO NOTHING
                RETURNING event_id
                """,
                (str(uuid.uuid4()), event.provider_message_id, event.event_type, event.event_timestamp,
                 event.recipient, event_hash, json.dumps(event.raw, default=str)),
            )
            inserted = cur.fetchone() is not None
            cur.execute(
                "SELECT reconcile_notification_ses_event(%s, %s::uuid, %s::uuid)",
                (event_hash, event.notification_id_tag, event.trace_id_tag),
            )
            return inserted


def main() -> None:
    if not QUEUE_URL:
        LOG.error("SES_EVENT_QUEUE_URL is empty; consumer cannot start")
        raise SystemExit(2)

    session = boto3.Session(profile_name=PROFILE, region_name=REGION)
    sqs = session.client("sqs")
    LOG.info("SES event consumer active region=%s queue=%s", REGION, QUEUE_URL)

    while True:
        try:
            response = sqs.receive_message(
                QueueUrl=QUEUE_URL,
                MaxNumberOfMessages=10,
                WaitTimeSeconds=WAIT_SECONDS,
                VisibilityTimeout=VISIBILITY_TIMEOUT,
            )
            messages = response.get("Messages", [])
            for message in messages:
                receipt = message.get("ReceiptHandle")
                try:
                    body = message.get("Body", "")
                    if body.strip() == SES_VALIDATION_MESSAGE:
                        LOG.info("CONTROL_MESSAGE_IGNORED sqs_message_id=%s", message.get("MessageId"))
                    else:
                        payload = unwrap_sqs_body(body)
                        event = parse_ses_event(payload)
                        inserted = persist_event(event)
                        LOG.info(
                            "event=%s message_id=%s inserted=%s",
                            event.event_type,
                            event.provider_message_id,
                            inserted,
                        )
                    if receipt:
                        sqs.delete_message(QueueUrl=QUEUE_URL, ReceiptHandle=receipt)
                except Exception:
                    LOG.exception("Unable to process SES/SQS message; leaving it for retry")
        except KeyboardInterrupt:
            return
        except Exception:
            LOG.exception("SQS poll failed; retrying")
            time.sleep(5)


if __name__ == "__main__":
    main()
