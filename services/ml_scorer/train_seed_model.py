from __future__ import annotations

import argparse
import hashlib
import json
import random
from datetime import datetime, timezone
from pathlib import Path

import joblib
import numpy as np
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import accuracy_score, f1_score
from sklearn.model_selection import train_test_split

from feature_extractor import FEATURE_NAMES, FEATURE_SCHEMA_VERSION, extract_feature_vector

MODEL_NAME = "soclab-random-forest"
MODEL_VERSION = "rf-0.1.1-engineering-seed"
RANDOM_STATE = 42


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


def build_seed_dataset(n_per_class: int = 350) -> tuple[np.ndarray, np.ndarray]:
    rng = random.Random(RANDOM_STATE)
    rows: list[list[float]] = []
    labels: list[str] = []

    benign_domains = ["example.com", "docs.example.org", "portal.example.net", "cdn.example.com"]
    risky_domains = ["login-secure-update.example", "verify-account-now.example", "x7q9-update.example", "secure-auth-check.example"]

    for _ in range(n_per_class):
        kind = rng.choice(["ipv4", "domain", "url"])
        rule_level = rng.randint(1, 4)
        obs = rng.randint(1, 3)
        if kind == "ipv4":
            # Mix RFC1918 and TEST-NET addresses across both classes so address class
            # semantics do not become a trivial label proxy in the engineering seed.
            if rng.random() < 0.5:
                value = f"192.168.{rng.randint(0, 15)}.{rng.randint(2, 240)}"
            else:
                value = f"198.51.100.{rng.randint(1, 250)}"
        elif kind == "domain":
            value = rng.choice(benign_domains)
        else:
            value = f"https://portal.example.com/{rng.choice(['home','status','help'])}?id={rng.randint(1,99)}"
        rows.append(extract_feature_vector(_message(kind, value, rule_level, obs)))
        labels.append("benign")

    for _ in range(n_per_class):
        kind = rng.choice(["ipv4", "domain", "url"])
        rule_level = rng.randint(5, 14)
        obs = rng.randint(1, 8)
        if kind == "ipv4":
            if rng.random() < 0.5:
                value = f"10.10.{rng.randint(0, 15)}.{rng.randint(2, 240)}"
            else:
                value = f"203.0.113.{rng.randint(1, 250)}"
        elif kind == "domain":
            value = rng.choice(risky_domains) + str(rng.randint(0, 99))
        else:
            value = f"http://verify-{rng.randint(100,999)}.example/{rng.choice(['login','update','auth'])}/{rng.randint(1000,9999)}?token={rng.randint(10000,99999)}"
        rows.append(extract_feature_vector(_message(kind, value, rule_level, obs)))
        labels.append("malicious")

    return np.asarray(rows, dtype=float), np.asarray(labels)


def train(output_dir: Path) -> dict:
    X, y = build_seed_dataset()
    X_train, X_test, y_train, y_test = train_test_split(
        X, y, test_size=0.25, random_state=RANDOM_STATE, stratify=y
    )
    dataset_hash = hashlib.sha256(X.tobytes() + y.astype("U16").tobytes()).hexdigest()

    model = RandomForestClassifier(
        n_estimators=160,
        max_depth=10,
        min_samples_leaf=2,
        class_weight="balanced",
        random_state=RANDOM_STATE,
        n_jobs=1,
    )
    model.fit(X_train, y_train)
    pred = model.predict(X_test)

    output_dir.mkdir(parents=True, exist_ok=True)
    model_path = output_dir / "model.joblib"
    metadata_path = output_dir / "metadata.json"
    joblib.dump(model, model_path)

    metadata = {
        "model_name": MODEL_NAME,
        "model_version": MODEL_VERSION,
        "algorithm": "RandomForestClassifier",
        "feature_schema_version": FEATURE_SCHEMA_VERSION,
        "feature_names": FEATURE_NAMES,
        "random_state": RANDOM_STATE,
        "training_mode": "DETERMINISTIC_SYNTHETIC_ENGINEERING_SEED",
        "validation_status": "NOT_FOR_RESEARCH_CLAIMS",
        "seed_dataset_sha256": dataset_hash,
        "training_rows": int(len(X_train)),
        "holdout_rows": int(len(X_test)),
        "engineering_holdout_accuracy": round(float(accuracy_score(y_test, pred)), 6),
        "engineering_holdout_macro_f1": round(float(f1_score(y_test, pred, average="macro")), 6),
        "created_at": datetime.now(timezone.utc).isoformat(),
        "notes": (
            "This model exists only to validate the software scoring pipeline. "
            "Its synthetic holdout metrics are not thesis results and must not be compared with scientific benchmarks."
        ),
    }
    metadata_path.write_text(json.dumps(metadata, indent=2), encoding="utf-8")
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
