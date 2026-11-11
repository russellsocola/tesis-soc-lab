from __future__ import annotations

import datetime as dt
import json
import logging
import os
import sys
import time
import uuid

import psycopg
from kafka import KafkaConsumer, KafkaProducer
from kafka.errors import KafkaError

BOOTSTRAP = os.getenv("KAFKA_BOOTSTRAP_SERVERS", "kafka:29092")
INPUT_TOPIC = os.getenv("KAFKA_INPUT_TOPIC", "soc.alerts.raw")
OUTPUT_TOPIC = os.getenv("KAFKA_OUTPUT_TOPIC", "soc.ioc.normalized")
GROUP_ID = os.getenv("KAFKA_GROUP_ID", "soclab-normalizer-v0.3")
DATABASE_URL = os.getenv("DATABASE_URL", "postgresql://soclab:soclab_dev_only@postgres:5432/soclab")
IOC_TTL_HOURS = int(os.getenv("IOC_TTL_HOURS", "24"))
LOG_LEVEL = os.getenv("LOG_LEVEL", "INFO").upper()

logging.basicConfig(level=getattr(logging, LOG_LEVEL, logging.INFO), format="%(asctime)s %(levelname)s %(message)s")
LOG = logging.getLogger("soclab.normalizer")

from ioc_utils import Candidate, extract_iocs, parse_ts


def connect_db() -> psycopg.Connection:
    delay = 1.0
    while True:
        try:
            conn = psycopg.connect(DATABASE_URL, autocommit=False)
            with conn.cursor() as cur:
                cur.execute("SELECT 1")
            LOG.info("connected_to_postgres")
            return conn
        except psycopg.Error as exc:
            LOG.warning("postgres_unavailable error=%s retry_in=%.1fs", exc.__class__.__name__, delay)
            time.sleep(delay)
            delay = min(delay * 1.5, 15.0)


def connect_producer() -> KafkaProducer:
    delay = 1.0
    while True:
        try:
            producer = KafkaProducer(
                bootstrap_servers=BOOTSTRAP,
                value_serializer=lambda v: json.dumps(v, ensure_ascii=False, separators=(",", ":")).encode("utf-8"),
                key_serializer=lambda v: v.encode("utf-8") if isinstance(v, str) else v,
                acks="all",
                retries=8,
                request_timeout_ms=15000,
                bootstrap_timeout_ms=10000,
            )
            LOG.info("connected_producer_to_kafka bootstrap=%s", BOOTSTRAP)
            return producer
        except (KafkaError, OSError) as exc:
            LOG.warning("kafka_producer_unavailable error=%s retry_in=%.1fs", exc.__class__.__name__, delay)
            time.sleep(delay)
            delay = min(delay * 1.5, 15.0)


def persist_event_and_iocs(conn: psycopg.Connection, envelope: dict[str, Any], candidates: list[Candidate]) -> list[dict[str, Any]]:
    trace_id = str(envelope["trace_id"])
    observed_at = parse_ts(envelope.get("observed_at"))
    valid_until = observed_at + dt.timedelta(hours=IOC_TTL_HOURS)
    agent = envelope.get("agent") or {}
    rule = envelope.get("rule") or {}

    with conn.cursor() as cur:
        cur.execute(
            """
            INSERT INTO soc_events (
                trace_id, wazuh_event_id, source, observed_at, agent_id, agent_name,
                rule_id, rule_level, rule_description, full_log, raw_event
            ) VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s::jsonb)
            ON CONFLICT (trace_id) DO UPDATE SET
                observed_at = EXCLUDED.observed_at,
                full_log = EXCLUDED.full_log,
                raw_event = EXCLUDED.raw_event
            RETURNING event_pk
            """,
            (
                trace_id,
                str(envelope.get("event_id") or trace_id),
                str(envelope.get("source") or "wazuh"),
                observed_at,
                agent.get("id"),
                agent.get("name"),
                rule.get("id"),
                rule.get("level"),
                rule.get("description"),
                envelope.get("full_log"),
                json.dumps(envelope, ensure_ascii=False),
            ),
        )
        event_pk = int(cur.fetchone()[0])

        messages: list[dict[str, Any]] = []
        for c in candidates:
            cur.execute(
                """
                INSERT INTO iocs (
                    ioc_id, fingerprint, ioc_type, original_value, normalized_value,
                    first_seen, last_seen, valid_from, valid_until, confidence, status
                ) VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,NULL,'ACTIVE')
                ON CONFLICT (fingerprint) DO UPDATE SET
                    first_seen = LEAST(iocs.first_seen, EXCLUDED.first_seen),
                    last_seen = GREATEST(iocs.last_seen, EXCLUDED.last_seen),
                    valid_from = LEAST(iocs.valid_from, EXCLUDED.valid_from),
                    valid_until = GREATEST(iocs.valid_until, EXCLUDED.valid_until),
                    status = CASE
                        WHEN iocs.status IN ('REVOKED','WHITELISTED') THEN iocs.status
                        ELSE 'ACTIVE'
                    END,
                    updated_at = NOW()
                RETURNING ioc_id, first_seen, last_seen, valid_until, status, confidence
                """,
                (c.ioc_id, c.fingerprint, c.ioc_type, c.original_value, c.normalized_value, observed_at, observed_at, observed_at, valid_until),
            )
            ioc_id, first_seen, last_seen, db_valid_until, status, confidence = cur.fetchone()
            observation_id = str(uuid.uuid5(uuid.NAMESPACE_URL, f"soclab:observation:{ioc_id}:{trace_id}"))
            cur.execute(
                """
                INSERT INTO ioc_observations (
                    observation_id, ioc_id, event_pk, trace_id, observed_at, extraction_method, context
                ) VALUES (%s,%s,%s,%s,%s,%s,%s::jsonb)
                ON CONFLICT (ioc_id, trace_id) DO NOTHING
                """,
                (
                    observation_id,
                    str(ioc_id),
                    event_pk,
                    trace_id,
                    observed_at,
                    c.extraction_method,
                    json.dumps({"rule_id": rule.get("id"), "agent_id": agent.get("id")}),
                ),
            )
            cur.execute("SELECT COUNT(*) FROM ioc_observations WHERE ioc_id = %s", (str(ioc_id),))
            observation_count = int(cur.fetchone()[0])
            message_id = str(uuid.uuid5(uuid.NAMESPACE_URL, f"soclab:normalized:{ioc_id}:{trace_id}"))
            messages.append(
                {
                    "schema_version": "0.3.0",
                    "message_id": message_id,
                    "trace_id": trace_id,
                    "wazuh_event_id": str(envelope.get("event_id") or trace_id),
                    "observed_at": observed_at.isoformat().replace("+00:00", "Z"),
                    "ioc": {
                        "ioc_id": str(ioc_id),
                        "type": c.ioc_type,
                        "original_value": c.original_value,
                        "normalized_value": c.normalized_value,
                        "fingerprint": c.fingerprint,
                        "first_seen": first_seen.isoformat().replace("+00:00", "Z"),
                        "last_seen": last_seen.isoformat().replace("+00:00", "Z"),
                        "valid_until": db_valid_until.isoformat().replace("+00:00", "Z"),
                        "status": status,
                        "confidence": float(confidence) if confidence is not None else None,
                        "observation_count": observation_count,
                    },
                    "provenance": {
                        "source": "wazuh",
                        "agent_id": agent.get("id"),
                        "rule_id": rule.get("id"),
                        "rule_level": rule.get("level"),
                        "rule_description": rule.get("description"),
                        "extraction_method": c.extraction_method,
                    },
                }
            )
    return messages


def expire_iocs(conn: psycopg.Connection) -> int:
    with conn.cursor() as cur:
        cur.execute(
            """
            UPDATE iocs
               SET status='EXPIRED', updated_at=NOW()
             WHERE status IN ('ACTIVE','WATCH') AND valid_until <= NOW()
            """
        )
        changed = cur.rowcount
    conn.commit()
    return changed


def main() -> int:
    LOG.info(
        "normalizer_start input=%s output=%s group=%s ttl_hours=%s",
        INPUT_TOPIC,
        OUTPUT_TOPIC,
        GROUP_ID,
        IOC_TTL_HOURS,
    )
    conn = connect_db()
    producer = connect_producer()
    consumer = KafkaConsumer(
        INPUT_TOPIC,
        bootstrap_servers=BOOTSTRAP,
        group_id=GROUP_ID,
        auto_offset_reset="latest",
        enable_auto_commit=False,
        value_deserializer=lambda b: json.loads(b.decode("utf-8")),
        consumer_timeout_ms=1000,
    )
    LOG.info("connected_consumer_to_kafka bootstrap=%s", BOOTSTRAP)

    last_expiry = 0.0
    try:
        while True:
            had_message = False
            for record in consumer:
                had_message = True
                envelope = record.value
                try:
                    candidates = extract_iocs(envelope)
                    messages = persist_event_and_iocs(conn, envelope, candidates)
                    for msg in messages:
                        producer.send(OUTPUT_TOPIC, key=msg["ioc"]["ioc_id"], value=msg).get(timeout=15)
                    conn.commit()
                    consumer.commit()
                    LOG.info(
                        "normalized trace_id=%s wazuh_event_id=%s iocs=%s offset=%s",
                        envelope.get("trace_id"),
                        envelope.get("event_id"),
                        len(messages),
                        record.offset,
                    )
                except Exception:
                    conn.rollback()
                    LOG.exception("normalization_failed topic=%s partition=%s offset=%s", record.topic, record.partition, record.offset)
                    time.sleep(1)
            now = time.time()
            if now - last_expiry >= 60:
                try:
                    changed = expire_iocs(conn)
                    if changed:
                        LOG.info("expired_iocs count=%s", changed)
                except psycopg.Error:
                    conn.rollback()
                    LOG.exception("ioc_expiry_failed")
                last_expiry = now
            if not had_message:
                time.sleep(0.5)
    finally:
        try:
            producer.flush(timeout=10)
            producer.close(timeout=10)
        finally:
            consumer.close()
            conn.close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
