from __future__ import annotations

import hashlib
import json
import logging
import os
import threading
import time
import uuid
from datetime import datetime, timezone
from typing import Any

from fastapi import FastAPI, HTTPException, Query
from kafka import KafkaConsumer, KafkaProducer
from pydantic import BaseModel, Field

from policy import should_notify
from providers import LabSimulatorProvider, SesProvider
from providers.base import ProviderResult
from storage import connection, recent
from template import render_alert_email

logging.basicConfig(level=os.getenv("LOG_LEVEL", "INFO"))
LOG = logging.getLogger("notification-gateway")

REQUEST_TOPIC = os.getenv("NOTIFICATION_REQUEST_TOPIC", "soc.notifications.requested")
RESULT_TOPIC = os.getenv("NOTIFICATION_RESULT_TOPIC", "soc.notifications.results")
BOOTSTRAP = os.getenv("KAFKA_BOOTSTRAP_SERVERS", "kafka:9092")
EXECUTION_MODE = os.getenv("NOTIFICATION_EXECUTION_MODE", "LAB_SIMULATOR").upper()
POLICY_VERSION = os.getenv("NOTIFICATION_POLICY_VERSION", "notify-0.1.0-lab")
MIN_PRIORITY = os.getenv("NOTIFICATION_MIN_PRIORITY", "HIGH").upper()
KAFKA_ENABLED = os.getenv("NOTIFICATION_KAFKA_ENABLED", "false").lower() in {"1", "true", "yes", "on"}
DEFAULT_RECIPIENT = os.getenv("SES_DEFAULT_RECIPIENT", "success@simulator.amazonses.com")
FROM_EMAIL = os.getenv("SES_FROM_EMAIL", "")
SES_CONFIGURATION_SET = os.getenv("SES_CONFIGURATION_SET", "").strip()

app = FastAPI(title="SOC Lab Notification Gateway", version="0.10.2")


class NotificationInput(BaseModel):
    trace_id: str | None = None
    priority_result_id: str | None = None
    priority: str = "HIGH"
    priority_score: float | None = None
    ioc: str | None = None
    observed_at: str | None = None
    wazuh_rule_id: str | int | None = None
    wazuh_rule_description: str | None = None
    rf_probability: float | None = None
    mbk_cluster: int | None = None
    mbk_distance: float | None = None
    recipient: str | None = None
    recipient_alias: str = "SOC_LAB"
    channel: str = "EMAIL"
    force: bool = False
    metadata: dict[str, Any] = Field(default_factory=dict)


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


def _dedupe_key(item: NotificationInput, recipient: str) -> str:
    base = "|".join([
        item.trace_id or "no-trace",
        str(item.priority_result_id or "no-priority-result"),
        item.channel.upper(),
        recipient.lower(),
        POLICY_VERSION,
    ])
    return hashlib.sha256(base.encode("utf-8")).hexdigest()


def _provider():
    if EXECUTION_MODE == "AWS_SES":
        return SesProvider()
    return LabSimulatorProvider()


def _producer() -> KafkaProducer | None:
    try:
        return KafkaProducer(
            bootstrap_servers=BOOTSTRAP,
            value_serializer=lambda value: json.dumps(value, default=str).encode("utf-8"),
            acks="all",
            request_timeout_ms=5000,
            api_version_auto_timeout_ms=5000,
            max_block_ms=5000,
        )
    except Exception as exc:
        LOG.warning("Kafka producer unavailable: %s", exc)
        return None


def _publish_result(result: dict[str, Any]) -> None:
    if not KAFKA_ENABLED:
        return
    producer = _producer()
    if producer is None:
        return
    try:
        producer.send(RESULT_TOPIC, result).get(timeout=5)
        producer.flush(timeout=5)
    except Exception as exc:
        LOG.warning("Unable to publish notification result: %s", exc)
    finally:
        producer.close(timeout=5)


RESULT_FIELDS = (
    "notification_id, trace_id, priority, channel, provider, status, provider_message_id, "
    "policy_version, dispatch_latency_ms, error_code, acceptance_source"
)


def durable_result(row) -> dict[str, Any]:
    result = dict(row)
    result["notification_id"] = str(result["notification_id"])
    if result["dispatch_latency_ms"] is not None:
        result["dispatch_latency_ms"] = round(result["dispatch_latency_ms"], 3)
    return result


def dispatch(item: NotificationInput) -> dict[str, Any]:
    requested_at = utcnow()
    notification_id = str(uuid.uuid4())
    attempt_id = str(uuid.uuid4())
    recipient = item.recipient or DEFAULT_RECIPIENT
    channel = item.channel.upper()
    priority = item.priority.upper()
    dedupe_key = _dedupe_key(item, recipient)

    if channel != "EMAIL":
        raise HTTPException(status_code=400, detail="Only EMAIL is implemented in MVP 0.10.0")

    suppressed = not item.force and not should_notify(priority, MIN_PRIORITY)
    if not suppressed and EXECUTION_MODE == "AWS_SES" and not FROM_EMAIL:
        raise HTTPException(status_code=503, detail="SES_FROM_EMAIL is required in AWS_SES mode")

    status = "SUPPRESSED_POLICY" if suppressed else "RESERVED"
    provider_name = "AWS_SES" if EXECUTION_MODE == "AWS_SES" else "LAB_SIMULATOR"
    payload = item.model_dump()
    with connection() as conn:
        with conn.cursor() as cur:
            cur.execute(
                """
                INSERT INTO notification_requests
                    (notification_id, trace_id, priority_result_id, priority, priority_score, channel,
                     provider, recipient_alias, recipient_address, policy_version, status, requested_at,
                     completed_at, dedupe_key, payload_json)
                VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s::jsonb)
                ON CONFLICT (dedupe_key) DO NOTHING
                RETURNING notification_id
                """,
                (notification_id, item.trace_id, item.priority_result_id, priority, item.priority_score,
                 channel, provider_name, item.recipient_alias, recipient, POLICY_VERSION, status,
                 requested_at, utcnow() if suppressed else None, dedupe_key, json.dumps(payload, default=str)),
            )
            if cur.fetchone() is None:
                cur.execute(f"SELECT {RESULT_FIELDS} FROM notification_requests WHERE dedupe_key=%s",
                            (dedupe_key,))
                existing = durable_result(cur.fetchone())
                return {
                    **existing,
                    "status": "SUPPRESSED_DUPLICATE",
                    "original_status": existing["status"],
                    "dedupe_of": existing["notification_id"],
                }

    if suppressed:
        result = {"notification_id": notification_id, "status": status, "policy_version": POLICY_VERSION}
        _publish_result(result)
        return result

    started_at = utcnow()
    with connection() as conn:
        with conn.cursor() as cur:
            cur.execute(
                "UPDATE notification_requests SET status='DISPATCHING' WHERE notification_id=%s",
                (notification_id,),
            )
            cur.execute(
                """
                INSERT INTO notification_attempts
                    (attempt_id, notification_id, attempt_number, provider, started_at, status)
                VALUES (%s,%s,1,%s,%s,'DISPATCHING')
                """,
                (attempt_id, notification_id, provider_name, started_at),
            )

    subject = None
    latency_ms = None
    try:
        subject, text_body = render_alert_email(payload)
        provider = _provider()
    except Exception as exc:
        LOG.exception("Notification preparation failed notification_id=%s", notification_id)
        provider_result = ProviderResult(False, provider_name, None, type(exc).__name__)
    else:
        started = time.perf_counter()
        try:
            provider_result = provider.send_email(
                sender=FROM_EMAIL or "soclab-simulator@invalid.local",
                recipient=recipient,
                subject=subject,
                text_body=text_body,
                notification_id=notification_id,
                trace_id=item.trace_id,
            )
        except Exception as exc:
            LOG.exception("Provider outcome unknown notification_id=%s", notification_id)
            provider_result = ProviderResult(False, provider_name, None, type(exc).__name__, uncertain=True)
        latency_ms = (time.perf_counter() - started) * 1000.0

    completed_at = utcnow()
    if provider_result.uncertain or (provider_result.accepted and not provider_result.provider_message_id):
        status = "OUTCOME_UNKNOWN"
    elif provider_result.accepted:
        status = "PROVIDER_ACCEPTED"
    else:
        status = "FAILED_CONTROLLED"
    error_code = provider_result.error_code
    if status == "OUTCOME_UNKNOWN" and not error_code:
        error_code = "MISSING_PROVIDER_MESSAGE_ID"

    with connection() as conn:
        with conn.cursor() as cur:
            cur.execute(
                f"""
                UPDATE notification_requests
                   SET provider=%s, subject=%s, status=%s, completed_at=%s,
                       provider_message_id=%s, dispatch_latency_ms=%s, error_code=%s, error_detail=%s,
                       acceptance_source=%s
                 WHERE notification_id=%s AND status='DISPATCHING'
                 RETURNING {RESULT_FIELDS}
                """,
                (provider_result.provider, subject, status, completed_at, provider_result.provider_message_id,
                 latency_ms, error_code, provider_result.error_detail,
                 "SES_SYNC_RESPONSE" if status == "PROVIDER_ACCEPTED" and provider_name == "AWS_SES" else None,
                 notification_id),
            )
            row = cur.fetchone()
            if row is None:
                # An SES event reconciled the request while the synchronous call was in flight.
                cur.execute(f"SELECT {RESULT_FIELDS} FROM notification_requests WHERE notification_id=%s",
                            (notification_id,))
                row = cur.fetchone()
            else:
                cur.execute(
                    """
                    UPDATE notification_attempts
                       SET provider=%s, finished_at=%s, status=%s, provider_message_id=%s,
                           dispatch_latency_ms=%s, error_code=%s, error_detail=%s
                     WHERE attempt_id=%s
                    """,
                    (provider_result.provider, completed_at, status, provider_result.provider_message_id,
                     latency_ms, error_code, provider_result.error_detail, attempt_id),
                )

    result = {**durable_result(row), "configuration_set": SES_CONFIGURATION_SET or None}
    _publish_result(result)
    return result


@app.get("/api/health")
def health() -> dict[str, Any]:
    db_ok = False
    try:
        with connection(retries=1, delay_s=0) as conn:
            with conn.cursor() as cur:
                cur.execute("SELECT 1")
                db_ok = cur.fetchone() is not None
    except Exception:
        db_ok = False
    return {
        "status": "ok" if db_ok else "degraded",
        "service": "notification-gateway",
        "execution_mode": EXECUTION_MODE,
        "policy_version": POLICY_VERSION,
        "minimum_priority": MIN_PRIORITY,
        "kafka_enabled": KAFKA_ENABLED,
        "database": db_ok,
        "ses_configuration_set": SES_CONFIGURATION_SET or None,
        "delivery_event_tracking": bool(SES_CONFIGURATION_SET),
    }


@app.post("/api/v1/notifications")
def create_notification(item: NotificationInput) -> dict[str, Any]:
    return dispatch(item)


@app.post("/api/v1/notifications/test")
def test_notification(item: NotificationInput) -> dict[str, Any]:
    item.force = True
    return dispatch(item)


@app.get("/api/v1/notifications/recent")
def recent_notifications(limit: int = Query(20, ge=1, le=100)) -> dict[str, Any]:
    return {"items": recent(limit)}


def kafka_worker() -> None:
    while True:
        try:
            consumer = KafkaConsumer(
                REQUEST_TOPIC,
                bootstrap_servers=BOOTSTRAP,
                group_id="soclab-notification-gateway-v1",
                auto_offset_reset="earliest",
                enable_auto_commit=False,
                value_deserializer=lambda value: json.loads(value.decode("utf-8")),
            )
            LOG.info("Notification Kafka consumer active on %s", REQUEST_TOPIC)
            for message in consumer:
                try:
                    payload = NotificationInput(**message.value)
                    dispatch(payload)
                    consumer.commit()
                except Exception:
                    LOG.exception("Notification request failed; offset left uncommitted for controlled retry")
                    time.sleep(2)
        except Exception as exc:
            LOG.warning("Kafka consumer unavailable: %s", exc)
            time.sleep(5)


@app.on_event("startup")
def startup() -> None:
    if not KAFKA_ENABLED:
        LOG.info("Kafka integration disabled for notification foundation MVP")
        return
    thread = threading.Thread(target=kafka_worker, name="notification-kafka-worker", daemon=True)
    thread.start()
