from __future__ import annotations

import json
import logging
import os
import sys
import time
import uuid
from pathlib import Path

import joblib
import psycopg
from kafka import KafkaConsumer, KafkaProducer
from kafka.errors import KafkaError

from cluster_math import anomaly_signal, euclidean_distance
from feature_extractor import FEATURE_NAMES, FEATURE_SCHEMA_VERSION, extract_feature_dict, extract_feature_vector

BOOTSTRAP = os.getenv("KAFKA_BOOTSTRAP_SERVERS", "kafka:29092")
INPUT_TOPIC = os.getenv("KAFKA_INPUT_TOPIC", "soc.ioc.normalized")
OUTPUT_TOPIC = os.getenv("KAFKA_OUTPUT_TOPIC", "soc.ml.clustered")
GROUP_ID = os.getenv("KAFKA_GROUP_ID", "soclab-mbk-v0.5")
DATABASE_URL = os.getenv("DATABASE_URL", "postgresql://soclab:soclab_dev_only@postgres:5432/soclab")
MODEL_PATH = Path(os.getenv("MODEL_PATH", "/app/model/model.joblib"))
SCALER_PATH = Path(os.getenv("SCALER_PATH", "/app/model/scaler.joblib"))
MODEL_METADATA_PATH = Path(os.getenv("MODEL_METADATA_PATH", "/app/model/metadata.json"))
LOG_LEVEL = os.getenv("LOG_LEVEL", "INFO").upper()

logging.basicConfig(level=getattr(logging, LOG_LEVEL, logging.INFO), format="%(asctime)s %(levelname)s %(message)s")
LOG = logging.getLogger("soclab.mbk_clusterer")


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
                key_serializer=lambda v: str(v).encode("utf-8"),
                acks="all",
                retries=5,
                enable_idempotence=True,
                bootstrap_timeout_ms=10000,
            )
            LOG.info("connected_producer_to_kafka bootstrap=%s", BOOTSTRAP)
            return producer
        except (KafkaError, OSError) as exc:
            LOG.warning("kafka_unavailable error=%s retry_in=%.1fs", exc.__class__.__name__, delay)
            time.sleep(delay)
            delay = min(delay * 1.5, 15.0)


def load_model():
    model = joblib.load(MODEL_PATH)
    scaler = joblib.load(SCALER_PATH)
    metadata = json.loads(MODEL_METADATA_PATH.read_text(encoding="utf-8"))
    if metadata.get("feature_schema_version") != FEATURE_SCHEMA_VERSION:
        raise RuntimeError(
            f"Feature schema mismatch: model={metadata.get('feature_schema_version')} code={FEATURE_SCHEMA_VERSION}"
        )
    if list(metadata.get("feature_names") or []) != FEATURE_NAMES:
        raise RuntimeError("Feature order mismatch between model metadata and clusterer code")
    return model, scaler, metadata


def register_model(conn: psycopg.Connection, metadata: dict) -> None:
    with conn.cursor() as cur:
        cur.execute(
            """
            INSERT INTO ml_models(model_version, model_name, algorithm, feature_schema_version,
                                  training_mode, validation_status, metadata)
            VALUES (%s,%s,%s,%s,%s,%s,%s::jsonb)
            ON CONFLICT (model_version) DO UPDATE SET
                model_name=EXCLUDED.model_name,
                algorithm=EXCLUDED.algorithm,
                feature_schema_version=EXCLUDED.feature_schema_version,
                training_mode=EXCLUDED.training_mode,
                validation_status=EXCLUDED.validation_status,
                metadata=EXCLUDED.metadata
            """,
            (
                metadata["model_version"], metadata["model_name"], metadata["algorithm"],
                metadata["feature_schema_version"], metadata["training_mode"],
                metadata["validation_status"], json.dumps(metadata),
            ),
        )
    conn.commit()


def cluster_message(model, scaler, metadata: dict, message: dict) -> dict:
    started = time.perf_counter()
    feature_dict = extract_feature_dict(message)
    vector = extract_feature_vector(message)
    scaled = scaler.transform([vector])[0]
    cluster_id = int(model.predict([scaled])[0])
    center = model.cluster_centers_[cluster_id]
    distance = float(euclidean_distance(scaled.tolist(), center.tolist()))
    p95 = float((metadata.get("distance_reference") or {}).get("p95") or 0.0)
    signal = float(anomaly_signal(distance, p95))
    elapsed_ms = (time.perf_counter() - started) * 1000.0

    ioc = message.get("ioc") or {}
    result_id = str(uuid.uuid5(uuid.NAMESPACE_URL, f"soclab:mbk:{message.get('trace_id')}:{ioc.get('ioc_id')}:{metadata['model_version']}"))
    return {
        "schema_version": "0.5.0",
        "result_id": result_id,
        "trace_id": str(message.get("trace_id")),
        "wazuh_event_id": str(message.get("wazuh_event_id")),
        "ioc_id": str(ioc.get("ioc_id")),
        "ioc_type": str(ioc.get("type")),
        "normalized_value": str(ioc.get("normalized_value")),
        "clustering": {
            "cluster_id": cluster_id,
            "distance_to_centroid": round(distance, 8),
            "anomaly_signal": round(signal, 8),
            "distance_reference_p95": p95,
            "distance_metric": "euclidean_on_standardized_features",
        },
        "model": {
            "name": metadata["model_name"],
            "version": metadata["model_version"],
            "algorithm": metadata["algorithm"],
            "validation_status": metadata["validation_status"],
        },
        "features": {
            "schema_version": FEATURE_SCHEMA_VERSION,
            "names": FEATURE_NAMES,
            "values": feature_dict,
        },
        "inference_latency_ms": round(elapsed_ms, 4),
        "clustered_at_epoch_ms": int(time.time() * 1000),
    }


def persist_result(conn: psycopg.Connection, result: dict) -> None:
    with conn.cursor() as cur:
        cur.execute(
            """
            INSERT INTO cluster_results (
                result_id, trace_id, ioc_id, model_version, cluster_id,
                distance_to_centroid, anomaly_signal, feature_schema_version,
                feature_vector, inference_latency_ms, result_payload
            ) VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s::jsonb,%s,%s::jsonb)
            ON CONFLICT (ioc_id, trace_id, model_version) DO UPDATE SET
                cluster_id=EXCLUDED.cluster_id,
                distance_to_centroid=EXCLUDED.distance_to_centroid,
                anomaly_signal=EXCLUDED.anomaly_signal,
                feature_schema_version=EXCLUDED.feature_schema_version,
                feature_vector=EXCLUDED.feature_vector,
                inference_latency_ms=EXCLUDED.inference_latency_ms,
                result_payload=EXCLUDED.result_payload,
                clustered_at=NOW()
            """,
            (
                result["result_id"], result["trace_id"], result["ioc_id"], result["model"]["version"],
                result["clustering"]["cluster_id"], result["clustering"]["distance_to_centroid"],
                result["clustering"]["anomaly_signal"], result["features"]["schema_version"],
                json.dumps(result["features"]["values"]), result["inference_latency_ms"], json.dumps(result),
            ),
        )
    conn.commit()


def main() -> int:
    LOG.info("mbk_clusterer_start input=%s output=%s group=%s", INPUT_TOPIC, OUTPUT_TOPIC, GROUP_ID)
    model, scaler, metadata = load_model()
    conn = connect_db()
    register_model(conn, metadata)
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
                try:
                    result = cluster_message(model, scaler, metadata, record.value)
                    persist_result(conn, result)
                    producer.send(OUTPUT_TOPIC, key=result["ioc_id"], value=result).get(timeout=15)
                    consumer.commit()
                    LOG.info(
                        "clustered trace_id=%s ioc_id=%s cluster=%s distance=%.6f anomaly_signal=%.4f latency_ms=%.4f offset=%s",
                        result["trace_id"], result["ioc_id"], result["clustering"]["cluster_id"],
                        result["clustering"]["distance_to_centroid"], result["clustering"]["anomaly_signal"],
                        result["inference_latency_ms"], record.offset,
                    )
                except Exception:
                    conn.rollback()
                    LOG.exception("mbk_clustering_failed topic=%s partition=%s offset=%s", record.topic, record.partition, record.offset)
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
