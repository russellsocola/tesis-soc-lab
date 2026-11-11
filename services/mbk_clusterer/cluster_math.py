from __future__ import annotations

import math


def euclidean_distance(a: list[float] | tuple[float, ...], b: list[float] | tuple[float, ...]) -> float:
    if len(a) != len(b):
        raise ValueError("Vectors must have the same length")
    return math.sqrt(sum((float(x) - float(y)) ** 2 for x, y in zip(a, b)))


def anomaly_signal(distance: float, reference_p95: float) -> float:
    """Engineering-only normalized distance signal in [0, 1].

    This is NOT a calibrated probability. 1.0 means the sample is at or beyond
    the p95 distance observed in the deterministic engineering seed dataset.
    """
    d = max(0.0, float(distance))
    ref = float(reference_p95)
    if ref <= 0:
        return 0.0 if d == 0 else 1.0
    return min(d / ref, 1.0)
