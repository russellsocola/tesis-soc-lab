from __future__ import annotations

import datetime as dt
import json
import logging
import os
import sys
import time
import uuid
from pathlib import Path

import psycopg
from psycopg.rows import dict_row
from kafka import KafkaConsumer, KafkaProducer
from kafka.errors import KafkaError

from priority_math import compute_priority, freshness_signal, frequency_signal, validate_policy

BOOTSTRAP = os.getenv("KAFKA_BOOTSTRAP_SERVERS", "kafka:29092")
INPUT_TOPIC = os.getenv("KAFKA_INPUT_TOPIC", "soc.ml.clustered")
OUTPUT_TOPIC = os.getenv("KAFKA_OUTPUT_TOPIC", "soc.alerts.prioritized")
GROUP_ID = os.getenv("KAFKA_GROUP_ID", "soclab-priority-v0.6")
DATABASE_URL = os.getenv("DATABASE_URL", "postgresql://soclab:soclab_dev_only@postgres:5432/soclab")
POLICY_PATH = Path(os.getenv("POLICY_PATH", "/app/policy.json"))
RF_WAIT_SECONDS = float(os.getenv("RF_WAIT_SECONDS", "20"))
LOG_LEVEL = os.getenv("LOG_LEVEL", "INFO").upper()

logging.basicConfig(level=getattr(logging, LOG_LEVEL, logging.INFO), format="%(asctime)s %(levelname)s %(message)s")
LOG = logging.getLogger("soclab.priority_engine")


def load_policy() -> dict:
    policy = json.loads(POLICY_PATH.read_text(encoding="utf-8"))
    validate_policy(policy)
    LOG.info("policy_loaded version=%s validation_status=%s", policy["policy_version"], policy["validation_status"])
    return policy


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


def register_policy(conn: psycopg.Connection, policy: dict) -> None:
    with conn.cursor() as cur:
        cur.execute(
            """
            INSERT INTO priority_policies(policy_version, policy_name, validation_status, definition)
            VALUES (%s,%s,%s,%s::jsonb)
            ON CONFLICT (policy_version) DO UPDATE SET
                policy_name=EXCLUDED.policy_name,
                validation_status=EXCLUDED.validation_status,
                definition=EXCLUDED.definition
            """,
            (policy["policy_version"], policy["policy_name"], policy["validation_status"], json.dumps(policy)),
        )
    conn.commit()


def fetch_inputs(conn: psycopg.Connection, trace_id: str, ioc_id: str) -> dict | None:
    with conn.cursor(row_factory=dict_row) as cur:
        cur.execute(
            """
            SELECT
                e.wazuh_event_id,
                e.rule_id,
                e.rule_level,
                e.rule_description,
                i.ioc_type,
                i.normalized_value,
                i.status AS ioc_status,
                i.last_seen,
                i.valid_until,
                (SELECT COUNT(*) FROM ioc_observations x WHERE x.ioc_id=i.ioc_id) AS observation_count,
                r.result_id AS rf_result_id,
                r.model_version AS rf_model_version,
                r.predicted_class AS rf_predicted_class,
                r.malicious_probability AS rf_probability,
                r.inference_latency_ms AS rf_latency_ms,
                c.result_id AS cluster_result_id,
                c.model_version AS cluster_model_version,
                c.cluster_id,
                c.distance_to_centroid,
                c.anomaly_signal,
                c.inference_latency_ms AS cluster_latency_ms,
                c.feature_schema_version
            FROM soc_events e
            JOIN ioc_observations o ON o.event_pk=e.event_pk
            JOIN iocs i ON i.ioc_id=o.ioc_id
            JOIN cluster_results c ON c.trace_id=e.trace_id AND c.ioc_id=i.ioc_id
            LEFT JOIN LATERAL (
                SELECT mr.*
                FROM ml_results mr
                JOIN ml_models mm ON mm.model_version=mr.model_version
                WHERE mr.trace_id=e.trace_id
                  AND mr.ioc_id=i.ioc_id
                  AND mm.algorithm='RandomForestClassifier'
                  AND mr.feature_schema_version=c.feature_schema_version
                ORDER BY mr.scored_at DESC
                LIMIT 1
            ) r ON TRUE
            WHERE e.trace_id=%s::uuid AND i.ioc_id=%s::uuid
            ORDER BY c.clustered_at DESC
            LIMIT 1
            """,
            (trace_id, ioc_id),
        )
        row = cur.fetchone()
    return dict(row) if row else None


def wait_for_inputs(conn: psycopg.Connection, trace_id: str, ioc_id: str, timeout: float) -> dict | None:
    deadline = time.time() + timeout
    while time.time() < deadline:
        row = fetch_inputs(conn, trace_id, ioc_id)
        if row and row.get("rf_result_id") is not None:
            return row
        time.sleep(0.5)
    return None


def prioritize(policy: dict, inputs: dict) -> dict:
    started = time.perf_counter()
    now = dt.datetime.now(dt.timezone.utc)
    freshness = freshness_signal(inputs["last_seen"], inputs["valid_until"], now, inputs["ioc_status"])
    frequency = frequency_signal(
        inputs["observation_count"],
        float(policy["context"]["frequency_saturation_observations"]),
    )
    calculation = compute_priority(
        wazuh_level=inputs.get("rule_level"),
        rf_probability=float(inputs["rf_probability"]),
        mbk_anomaly_signal=float(inputs["anomaly_signal"]),
        freshness=freshness,
        frequency=frequency,
        ioc_status=inputs["ioc_status"],
        policy=policy,
    )
    latency_ms = (time.perf_counter() - started) * 1000.0
    result_id = str(uuid.uuid5(
        uuid.NAMESPACE_URL,
        f"soclab:priority:{inputs['ioc_id']}:{inputs['trace_id']}:{policy['policy_version']}"
    ))
    return {
        "schema_version": "0.6.0",
        "result_id": result_id,
        "trace_id": inputs["trace_id"],
        "wazuh_event_id": inputs["wazuh_event_id"],
        "ioc_id": inputs["ioc_id"],
        "ioc_type": inputs["ioc_type"],
        "normalized_value": inputs["normalized_value"],
        "inputs": {
            "wazuh": {
                "rule_id": inputs.get("rule_id"),
                "rule_level": int(inputs.get("rule_level") or 0),
                "rule_description": inputs.get("rule_description"),
                "normalized_severity": calculation["signals"]["wazuh"],
            },
            "random_forest": {
                "result_id": str(inputs["rf_result_id"]),
                "model_version": inputs["rf_model_version"],
                "predicted_class": inputs["rf_predicted_class"],
                "malicious_probability": float(inputs["rf_probability"]),
                "inference_latency_ms": float(inputs["rf_latency_ms"]),
            },
            "mini_batch_kmeans": {
                "result_id": str(inputs["cluster_result_id"]),
                "model_version": inputs["cluster_model_version"],
                "cluster_id": int(inputs["cluster_id"]),
                "distance_to_centroid": float(inputs["distance_to_centroid"]),
                "anomaly_signal": float(inputs["anomaly_signal"]),
                "inference_latency_ms": float(inputs["cluster_latency_ms"]),
            },
            "context": {
                "ioc_status": inputs["ioc_status"],
                "last_seen": inputs["last_seen"].isoformat(),
                "valid_until": inputs["valid_until"].isoformat(),
                "observation_count": int(inputs["observation_count"]),
                "freshness_signal": calculation["signals"]["freshness"],
                "frequency_signal": calculation["signals"]["frequency"],
            },
        },
        "priority": {
            "score": calculation["score"],
            "level": calculation["level"],
            "policy_version": policy["policy_version"],
            "validation_status": policy["validation_status"],
            "weights": calculation["weights"],
            "component_points": calculation["component_points"],
            "override_applied": calculation["override_applied"],
        },
        "calculation_latency_ms": round(latency_ms, 4),
        "prioritized_at_epoch_ms": int(time.time() * 1000),
    }


def persist_result(conn: psycopg.Connection, result: dict) -> None:
    p = result["priority"]
    inputs = result["inputs"]
    with conn.cursor() as cur:
        cur.execute(
            """
            INSERT INTO priority_results (
                result_id, trace_id, ioc_id, policy_version, rf_result_id, cluster_result_id,
                wazuh_rule_level, rf_probability, mbk_anomaly_signal, freshness_signal,
                frequency_signal, priority_score, priority_level, component_scores,
                explanation, calculation_latency_ms, result_payload
            ) VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s::jsonb,%s::jsonb,%s,%s::jsonb)
            ON CONFLICT (ioc_id, trace_id, policy_version) DO UPDATE SET
                rf_result_id=EXCLUDED.rf_result_id,
                cluster_result_id=EXCLUDED.cluster_result_id,
                wazuh_rule_level=EXCLUDED.wazuh_rule_level,
                rf_probability=EXCLUDED.rf_probability,
                mbk_anomaly_signal=EXCLUDED.mbk_anomaly_signal,
                freshness_signal=EXCLUDED.freshness_signal,
                frequency_signal=EXCLUDED.frequency_signal,
                priority_score=EXCLUDED.priority_score,
                priority_level=EXCLUDED.priority_level,
                component_scores=EXCLUDED.component_scores,
                explanation=EXCLUDED.explanation,
                calculation_latency_ms=EXCLUDED.calculation_latency_ms,
                result_payload=EXCLUDED.result_payload,
                prioritized_at=NOW()
            """,
            (
                result["result_id"], result["trace_id"], result["ioc_id"], p["policy_version"],
                inputs["random_forest"]["result_id"], inputs["mini_batch_kmeans"]["result_id"],
                inputs["wazuh"]["rule_level"], inputs["random_forest"]["malicious_probability"],
                inputs["mini_batch_kmeans"]["anomaly_signal"], inputs["context"]["freshness_signal"],
                inputs["context"]["frequency_signal"], p["score"], p["level"],
                json.dumps(p["component_points"]),
                json.dumps({
                    "weights": p["weights"],
                    "override_applied": p["override_applied"],
                    "ioc_status": inputs["context"]["ioc_status"],
                }),
                result["calculation_latency_ms"], json.dumps(result),
            ),
        )
    conn.commit()


def main() -> int:
    policy = load_policy()
    LOG.info("priority_engine_start input=%s output=%s group=%s", INPUT_TOPIC, OUTPUT_TOPIC, GROUP_ID)
    conn = connect_db()
    register_policy(conn, policy)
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

    try:
        while True:
            had_message = False
            for record in consumer:
                had_message = True
                message = record.value
                trace_id = str(message.get("trace_id"))
                ioc_id = str(message.get("ioc_id"))
                try:
                    inputs = wait_for_inputs(conn, trace_id, ioc_id, RF_WAIT_SECONDS)
                    if not inputs:
                        raise RuntimeError("matching RF result not available before timeout")
                    inputs["trace_id"] = trace_id
                    inputs["ioc_id"] = ioc_id
                    result = prioritize(policy, inputs)
                    persist_result(conn, result)
                    producer.send(OUTPUT_TOPIC, key=ioc_id, value=result).get(timeout=15)
                    consumer.commit()
                    LOG.info(
                        "prioritized trace_id=%s ioc_id=%s score=%.4f level=%s policy=%s latency_ms=%.4f offset=%s",
                        trace_id, ioc_id, result["priority"]["score"], result["priority"]["level"],
                        result["priority"]["policy_version"], result["calculation_latency_ms"], record.offset,
                    )
                except Exception:
                    conn.rollback()
                    LOG.exception("priority_calculation_failed topic=%s partition=%s offset=%s", record.topic, record.partition, record.offset)
                    time.sleep(1)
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
