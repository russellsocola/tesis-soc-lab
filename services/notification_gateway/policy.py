from __future__ import annotations

PRIORITY_RANK = {
    "LOW": 10,
    "MEDIUM": 20,
    "HIGH": 30,
    "CRITICAL": 40,
}


def should_notify(priority: str, minimum_priority: str = "HIGH") -> bool:
    value = PRIORITY_RANK.get(str(priority).upper(), -1)
    threshold = PRIORITY_RANK.get(str(minimum_priority).upper(), PRIORITY_RANK["HIGH"])
    return value >= threshold
