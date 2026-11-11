from __future__ import annotations

import argparse
import hashlib
import json
import random
from datetime import datetime, timezone
from pathlib import Path

import joblib
import numpy as np
from sklearn.cluster import MiniBatchKMeans
from sklearn.metrics import silhouette_score
from sklearn.preprocessing import StandardScaler

from feature_extractor import FEATURE_NAMES, FEATURE_SCHEMA_VERSION, extract_feature_vector
from cluster_math import euclidean_distance

MODEL_NAME = "soclab-mini-batch-kmeans"
MODEL_VERSION = "mbk-0.1.0-engineering-seed"
RANDOM_STATE = 42
N_CLUSTERS = 4
BATCH_SIZE = 64


def _message(ioc_type: str, value: str, rule_level: int, observation_count: int) -> dict:
    return {
        "schema_version": "0.3.0",
        "ioc": {
            "type": ioc_type,
            "normalized_value": value,
            "observation_count": observation_count,
        },
        "provenance": {"rule_level": rule_level},
    }


def build_seed_dataset(rows: int = 900) -> np.ndarray:
    rng = random.Random(RANDOM_STATE)
    values: list[list[float]] = []
    benign_domains = ["example.com", "docs.example.org", "portal.example.net", "cdn.example.com"]
    unusual_domains = ["login-secure-update.example", "verify-account-now.example", "x7q9-update.example", "secure-auth-check.example"]

    for _ in range(rows):
        profile = rng.randrange(4)
        if profile == 0:
            # Low-severity IPv4 observations, mixing RFC1918 and TEST-NET.
            value = (f"192.168.{rng.randint(0,15)}.{rng.randint(2,240)}" if rng.random() < 0.5
                     else f"198.51.100.{rng.randint(1,250)}")
            message = _message("ipv4", value, rng.randint(1, 4), rng.randint(1, 3))
        elif profile == 1:
            # Higher-severity repeated IPv4 observations.
            value = (f"10.10.{rng.randint(0,15)}.{rng.randint(2,240)}" if rng.random() < 0.5
                     else f"203.0.113.{rng.randint(1,250)}")
            message = _message("ipv4", value, rng.randint(7, 14), rng.randint(3, 9))
        elif profile == 2:
            value = rng.choice(benign_domains)
            message = _message("domain", value, rng.randint(1, 7), rng.randint(1, 5))
        else:
            if rng.random() < 0.5:
                value = rng.choice(unusual_domains) + str(rng.randint(0, 99))
                message = _message("domain", value, rng.randint(5, 12), rng.randint(1, 7))
            else:
                value = f"http://verify-{rng.randint(100,999)}.example/{rng.choice(['login','update','auth'])}/{rng.randint(1000,9999)}?token={rng.randint(10000,99999)}"
                message = _message("url", value, rng.randint(5, 14), rng.randint(1, 8))
        values.append(extract_feature_vector(message))

    return np.asarray(values, dtype=float)


def train(output_dir: Path) -> dict:
    X = build_seed_dataset()
    dataset_hash = hashlib.sha256(X.tobytes()).hexdigest()

    scaler = StandardScaler()
    Xs = scaler.fit_transform(X)

    model = MiniBatchKMeans(
        n_clusters=N_CLUSTERS,
        batch_size=BATCH_SIZE,
        random_state=RANDOM_STATE,
        n_init="auto",
        reassignment_ratio=0.01,
        max_iter=200,
    )
    labels = model.fit_predict(Xs)

    centers = model.cluster_centers_
    distances = np.asarray([
        euclidean_distance(row.tolist(), centers[int(label)].tolist())
        for row, label in zip(Xs, labels)
    ], dtype=float)
    p50 = float(np.percentile(distances, 50))
    p95 = float(np.percentile(distances, 95))
    p99 = float(np.percentile(distances, 99))

    # Engineering diagnostic only. Do not use as thesis evidence.
    silhouette = float(silhouette_score(Xs, labels)) if len(set(labels.tolist())) > 1 else 0.0

    output_dir.mkdir(parents=True, exist_ok=True)
    joblib.dump(model, output_dir / "model.joblib")
    joblib.dump(scaler, output_dir / "scaler.joblib")

    metadata = {
        "model_name": MODEL_NAME,
        "model_version": MODEL_VERSION,
        "algorithm": "MiniBatchKMeans",
        "feature_schema_version": FEATURE_SCHEMA_VERSION,
        "feature_names": FEATURE_NAMES,
        "random_state": RANDOM_STATE,
        "training_mode": "DETERMINISTIC_SYNTHETIC_ENGINEERING_SEED",
        "validation_status": "NOT_FOR_RESEARCH_CLAIMS",
        "training_rows": int(len(X)),
        "n_clusters": N_CLUSTERS,
        "batch_size": BATCH_SIZE,
        "distance_reference": {
            "metric": "euclidean_on_standardized_features",
            "p50": round(p50, 8),
            "p95": round(p95, 8),
            "p99": round(p99, 8),
        },
        "anomaly_signal_definition": "min(distance_to_centroid / engineering_distance_p95, 1.0)",
        "engineering_silhouette": round(silhouette, 6),
        "seed_dataset_sha256": dataset_hash,
        "created_at": datetime.now(timezone.utc).isoformat(),
        "notes": (
            "Engineering-only clustering seed used to validate the hybrid software pipeline. "
            "Cluster IDs, silhouette and anomaly signal are not thesis validation results and "
            "must not be interpreted as calibrated maliciousness probabilities."
        ),
    }
    (output_dir / "metadata.json").write_text(json.dumps(metadata, indent=2), encoding="utf-8")
    return metadata


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--output-dir", default="/app/model")
    args = parser.parse_args()
    metadata = train(Path(args.output_dir))
    print(json.dumps(metadata, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
