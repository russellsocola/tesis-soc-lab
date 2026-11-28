"""Verify an engineering inference run without re-scoring its input."""
from __future__ import annotations

import datetime as dt
import json
import math
from dataclasses import dataclass
from decimal import Decimal, ROUND_HALF_UP
from uuid import UUID

SCOPE = "LAB_ENGINEERING"
VALIDATION = "NOT_FOR_RESEARCH_CLAIMS"
SCHEMA = "0.4.1"
COUNT = 28
RF = ("rf-0.1.1-engineering-seed", "RandomForestClassifier", "0.4.1")
MBK = ("mbk-0.1.0-engineering-seed", "MiniBatchKMeans", "0.5.0")


@dataclass(frozen=True)
class KafkaEvidence:
    topic: str
    partition: int
    offset: int
    raw_value: str
    payload: dict


def records(topic: str, output: str):
    for line in output.splitlines():
        columns = line.split(chr(9), 2)
        if len(columns) != 3 or not columns[0].startswith("Partition:") or not columns[1].startswith("Offset:"):
            continue
        partition = int(columns[0].split(":", 1)[1])
        offset = int(columns[1].split(":", 1)[1])
        raw = columns[2]
        payload = json.loads(raw)
        if not isinstance(payload, dict):
            raise ValueError(f"{topic}: Kafka payload no es un objeto JSON")
        yield KafkaEvidence(topic, partition, offset, raw, payload)


def require(condition: bool, detail: str) -> None:
    if not condition:
        raise ValueError(detail)


def identity(message: dict) -> tuple:
    return (message.get("trace_id"), (message.get("ioc") or message).get("ioc_id"),
            message.get("wazuh_event_id"))


def verify_normalized(message: dict, source: dict) -> None:
    verify_identity(message, source, "Entrada normalizada")
    ioc = message["ioc"]
    require(message["schema_version"] == "0.3.0", "Schema normalizado distinto de 0.3.0")
    UUID(message["message_id"])
    require(ioc["normalized_value"] == source["normalized_value"] and ioc["type"] == source["ioc_type"],
            "El IoC normalizado difiere de la observacion de PostgreSQL")
    require(isinstance(ioc["observation_count"], int) and ioc["observation_count"] >= 1,
            "observation_count invalido")
    require(dt.datetime.fromisoformat(message["observed_at"]) == dt.datetime.fromisoformat(source["observed_at"]),
            "El observed_at de Kafka difiere de la observacion Wazuh")
    require(message["provenance"]["agent_id"] == source["agent_id"], "Agente Wazuh distinto")
    verify_wazuh(message["provenance"], source)


def verify_identity(message: dict, expected: dict, label: str) -> None:
    require(identity(message) == identity(expected), f"{label}: trace_id / ioc_id / wazuh_event_id distintos")


def verify_wazuh(wazuh: dict, source: dict) -> None:
    for field in ("rule_id", "rule_level", "rule_description"):
        require(wazuh[field] == source[field], f"Evidencia Wazuh incompatible: {field}")


def numeric(value) -> bool:
    return type(value) in (int, float) and math.isfinite(value)


def ordered_features(result: dict, label: str) -> list[tuple[str, float]]:
    features = result["features"]
    require(features["schema_version"] == SCHEMA, f"{label}: feature schema esperado {SCHEMA}")
    names, values = features["names"], features["values"]
    require(isinstance(names, list) and len(names) == COUNT and len(set(names)) == COUNT,
            f"{label}: se esperaban 28 nombres unicos")
    require(isinstance(values, dict) and set(values) == set(names),
            f"{label}: se esperaban exactamente 28 valores para los nombres declarados")
    for name in names:
        require(numeric(values[name]), f"{label}: valor no numerico o no finito: {name}")
    return [(name, values[name]) for name in names]


def verify_features(rf: dict, mbk: dict, schema_names: list[str]) -> list[tuple[str, float]]:
    left = ordered_features(rf, "RF")
    right = ordered_features(mbk, "MBK")
    require(len(schema_names) == COUNT, "Contrato de features invalido")
    for index, ((rf_name, rf_value), (mbk_name, mbk_value), expected) in enumerate(
            zip(left, right, schema_names), start=1):
        require(rf_name == mbk_name == expected and rf_value == mbk_value,
                f"Feature {index} ({expected}): RF {rf_name}={rf_value}; MBK {mbk_name}={mbk_value}")
    return left


def verify_transport(kafka: KafkaEvidence | None, row: dict | None, label: str) -> dict:
    if kafka is None or row is None:
        kafka_flag = "presente" if kafka else "ausente"
        sql_flag = "presente" if row else "ausente"
        raise ValueError(f"{label}: evidencia incompleta (Kafka {kafka_flag}, SQL {sql_flag})")
    for field in ("result_id", "trace_id", "ioc_id"):
        require(kafka.payload[field] == row[field], f"{label}: {field} difiere entre Kafka y SQL")
    require(kafka.payload == row["result_payload"], f"{label}: payload Kafka distinto del persistido")
    return kafka.payload


def rounded(value, places: int) -> Decimal:
    return Decimal(str(value)).quantize(Decimal(10) ** -places, rounding=ROUND_HALF_UP)


def verify_model(record: KafkaEvidence, row: dict, source: dict, model: tuple[str, str, str]) -> dict:
    version, algorithm, event_schema = model
    result = verify_transport(record, row, algorithm)
    verify_identity(result, source, algorithm)
    require(result["schema_version"] == event_schema, f"{algorithm}: schema del mensaje incorrecto")
    require(result["normalized_value"] == source["normalized_value"] and result["ioc_type"] == source["ioc_type"],
            f"{algorithm}: IoC distinto del normalizado")
    metadata = result["model"]
    require((metadata["version"], metadata["algorithm"]) == (version, algorithm)
            and row["model_version"] == version, f"{algorithm}: version o algoritmo inesperado")
    require(metadata["validation_status"] == VALIDATION, f"{algorithm}: falta {VALIDATION}")
    ordered_features(result, algorithm)
    require(row["feature_schema_version"] == SCHEMA and row["feature_vector"] == result["features"]["values"],
            f"{algorithm}: features SQL distintas de Kafka")
    latency = result["inference_latency_ms"]
    require(numeric(latency) and latency >= 0 and rounded(latency, 4) == rounded(row["inference_latency_ms"], 4),
            f"{algorithm}: latencia SQL/Kafka incompatible")
    if model == RF:
        prediction = result["prediction"]
        probability = prediction["malicious_probability"]
        require(prediction["class"] in ("benign", "malicious") and prediction["class"] == row["predicted_class"],
                "RF: clase SQL/Kafka incompatible")
        require(numeric(probability) and 0 <= probability <= 1
                and probability == prediction["class_probabilities"]["malicious"]
                and rounded(probability, 6) == rounded(row["malicious_probability"], 6),
                "RF: malicious_probability SQL/Kafka incompatible")
    else:
        clustering = result["clustering"]
        require(clustering["distance_metric"] == "euclidean_on_standardized_features",
                "MBK: metrica de distancia incompatible")
        require(all(clustering[field] == row[field] for field in ("cluster_id", "distance_to_centroid", "anomaly_signal")),
                "MBK: cluster, distancia o anomalia SQL/Kafka incompatibles")
        require(numeric(clustering["distance_reference_p95"]) and clustering["distance_reference_p95"] >= 0,
                "MBK: referencia p95 invalida")
    return result


def verify_priority(record: KafkaEvidence, row: dict, source: dict, rf: dict, mbk: dict) -> dict:
    result = verify_transport(record, row, "Priority Engine")
    verify_identity(result, source, "Priority Engine")
    require(result["schema_version"] == "0.6.0", "Prioridad: schema de mensaje incorrecto")
    require(result["normalized_value"] == source["normalized_value"] and result["ioc_type"] == source["ioc_type"],
            "Prioridad: IoC distinto del normalizado")
    inputs = result["inputs"]
    verify_wazuh(inputs["wazuh"], source)
    require(row["wazuh_rule_level"] == source["rule_level"], "Prioridad: nivel Wazuh SQL distinto")
    r, c = inputs["random_forest"], inputs["mini_batch_kmeans"]
    require(r["result_id"] == row["rf_result_id"] == rf["result_id"], "Prioridad: rf_result_id incorrecto")
    require(c["result_id"] == row["cluster_result_id"] == mbk["result_id"],
            "Prioridad: cluster_result_id incorrecto")
    require(r["model_version"] == rf["model_version"] and c["model_version"] == mbk["model_version"],
            "Prioridad: referencia otra version RF o MBK")
    require(rounded(r["malicious_probability"], 6) == rounded(rf["malicious_probability"], 6)
            and r["malicious_probability"] == row["rf_probability"], "Prioridad: probabilidad RF distinta")
    require(c["cluster_id"] == mbk["cluster_id"] and c["distance_to_centroid"] == mbk["distance_to_centroid"]
            and c["anomaly_signal"] == mbk["anomaly_signal"] == row["mbk_anomaly_signal"],
            "Prioridad: cluster, distancia o anomalia MBK distintos")
    p = result["priority"]
    require(p["level"] == row["priority_level"] and rounded(p["score"], 4) == rounded(row["priority_score"], 4)
            and p["policy_version"] == row["policy_version"], "Prioridad: score, nivel o politica SQL/Kafka distintos")
    require(p["validation_status"] == VALIDATION, f"Prioridad: falta {VALIDATION}")
    return result
