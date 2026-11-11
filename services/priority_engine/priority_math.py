from __future__ import annotations

import datetime as dt
from typing import Any


def clamp(value: float, low: float = 0.0, high: float = 1.0) -> float:
    return max(low, min(high, float(value)))


def normalize_wazuh_level(level: int | float | None, maximum: float = 16.0) -> float:
    """Normalize Wazuh's engineering severity input to [0,1]."""
    if maximum <= 0:
        raise ValueError("maximum must be > 0")
    try:
        value = float(level or 0)
    except (TypeError, ValueError):
        value = 0.0
    return clamp(value / maximum)


def freshness_signal(
    last_seen: dt.datetime,
    valid_until: dt.datetime,
    now: dt.datetime,
    status: str,
) -> float:
    """Linear remaining-validity fraction. It is context, not maliciousness."""
    if str(status).upper() not in {"ACTIVE", "WATCH"}:
        return 0.0
    if last_seen.tzinfo is None or valid_until.tzinfo is None or now.tzinfo is None:
        raise ValueError("timestamps must be timezone-aware")
    window = (valid_until - last_seen).total_seconds()
    if window <= 0:
        return 0.0
    remaining = (valid_until - now).total_seconds()
    return clamp(remaining / window)


def frequency_signal(observation_count: int | float | None, saturation: float = 5.0) -> float:
    """Simple explainable recurrence signal; saturates at the configured count."""
    if saturation <= 0:
        raise ValueError("saturation must be > 0")
    try:
        count = max(0.0, float(observation_count or 0))
    except (TypeError, ValueError):
        count = 0.0
    return clamp(count / saturation)


def priority_level(score: float, thresholds: dict[str, Any]) -> str:
    score = max(0.0, min(100.0, float(score)))
    critical_min = float(thresholds["critical_min"])
    high_min = float(thresholds["high_min"])
    medium_min = float(thresholds["medium_min"])
    if score >= critical_min:
        return "CRITICAL"
    if score >= high_min:
        return "HIGH"
    if score >= medium_min:
        return "MEDIUM"
    return "LOW"


def validate_policy(policy: dict[str, Any]) -> None:
    required = {"policy_version", "weights", "thresholds", "context", "validation_status"}
    missing = required - set(policy)
    if missing:
        raise ValueError(f"policy missing keys: {sorted(missing)}")
    weights = policy["weights"]
    expected = {"wazuh", "random_forest", "mini_batch_kmeans", "freshness", "frequency"}
    if set(weights) != expected:
        raise ValueError(f"weights must contain exactly {sorted(expected)}")
    total = sum(float(v) for v in weights.values())
    if abs(total - 1.0) > 1e-9:
        raise ValueError(f"weights must sum to 1.0, got {total}")
    thresholds = policy["thresholds"]
    ordered = [float(thresholds[k]) for k in ("medium_min", "high_min", "critical_min")]
    if not (0 <= ordered[0] < ordered[1] < ordered[2] <= 100):
        raise ValueError("thresholds must be ordered within [0,100]")
    if float(policy["context"]["frequency_saturation_observations"]) <= 0:
        raise ValueError("frequency saturation must be > 0")


def compute_priority(
    *,
    wazuh_level: int | float | None,
    rf_probability: float,
    mbk_anomaly_signal: float,
    freshness: float,
    frequency: float,
    ioc_status: str,
    policy: dict[str, Any],
) -> dict[str, Any]:
    validate_policy(policy)
    maximum = float(policy.get("wazuh", {}).get("maximum_level", 16.0))
    signals = {
        "wazuh": normalize_wazuh_level(wazuh_level, maximum),
        "random_forest": clamp(rf_probability),
        "mini_batch_kmeans": clamp(mbk_anomaly_signal),
        "freshness": clamp(freshness),
        "frequency": clamp(frequency),
    }
    weights = {k: float(v) for k, v in policy["weights"].items()}
    component_points = {k: round(signals[k] * weights[k] * 100.0, 6) for k in signals}
    raw_score = sum(component_points.values())

    override_applied: dict[str, Any] | None = None
    overrides = policy.get("overrides") or {}
    suppressed = {str(x).upper() for x in overrides.get("suppressed_ioc_statuses", [])}
    if str(ioc_status).upper() in suppressed:
        cap = float(overrides.get("suppressed_status_score_cap", 20.0))
        if raw_score > cap:
            override_applied = {
                "type": "ioc_status_score_cap",
                "ioc_status": str(ioc_status).upper(),
                "pre_override_score": round(raw_score, 6),
                "cap": cap,
            }
            raw_score = cap

    score = round(max(0.0, min(100.0, raw_score)), 4)
    level = priority_level(score, policy["thresholds"])
    return {
        "score": score,
        "level": level,
        "signals": {k: round(v, 8) for k, v in signals.items()},
        "weights": weights,
        "component_points": component_points,
        "override_applied": override_applied,
    }
