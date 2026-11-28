"""Read and verify native Wazuh correlation evidence for one laboratory run."""
from __future__ import annotations

import datetime as dt
import json
import re
import time
import xml.etree.ElementTree as ET
from collections.abc import Callable, Iterable
from typing import Any

BASE_RULE = "5710"
CORRELATED_RULE = "5712"
FREQUENCY = 8
TIMEFRAME = 120
MARKER = re.compile(r"\binvalid user (\S+)")


def marker_in(log: Any) -> str | None:
    match = MARKER.search(log) if isinstance(log, str) else None
    return match.group(1) if match else None


def sources(run_id: str) -> tuple[str, str, str]:
    # Disjoint TEST-NET subnets. Derive host octets from the random run ID.
    return tuple(f"{network}.{1 + int(run_id[i:i+2], 16) % 254}"
                 for network, i in zip(("203.0.113", "198.51.100", "192.0.2"), (0, 2, 4)))


def native_rule_available(xml: str) -> bool:
    try:
        root = ET.fromstring(xml)
    except ET.ParseError:
        return False
    base = root.find(f".//rule[@id='{BASE_RULE}']")
    correlation = root.find(f".//rule[@id='{CORRELATED_RULE}']")
    return (
        base is not None and base.get("level") == "5" and correlation is not None
        and correlation.get("level") == "10"
        and correlation.get("frequency") == str(FREQUENCY)
        and correlation.get("timeframe") == str(TIMEFRAME)
        and correlation.findtext("if_matched_sid") == BASE_RULE
        and any(correlation.find(tag) is not None for tag in ("same_source_ip", "same_srcip"))
    )


def json_objects(output: str) -> Iterable[dict]:
    for line in output.splitlines():
        try:
            value = json.loads(line)
        except json.JSONDecodeError:
            continue
        if isinstance(value, dict):
            yield value


def scoped_alerts(alerts: Iterable[dict], expected: dict[str, str], agent_id: str,
                  started_at: dt.datetime, *, history: bool = False) -> list[dict]:
    findings = []
    for alert in alerts:
        markers = {marker_in(alert.get("full_log"))}
        if history and rule_id(alert) == CORRELATED_RULE:
            for line in str(alert.get("previous_output") or "").splitlines():
                markers.add(marker_in(line))
        source = (alert.get("data") or {}).get("srcip")
        if not any(marker in expected and expected[marker] == source for marker in markers):
            continue
        if str((alert.get("agent") or {}).get("id")) != agent_id or not alert.get("id"):
            continue
        try:
            timestamp = dt.datetime.fromisoformat(str(alert.get("timestamp")))
        except ValueError:
            continue
        if timestamp.tzinfo is not None and timestamp >= started_at:
            findings.append(alert)
    return findings


def rule_id(alert: dict) -> str:
    return str((alert.get("rule") or {}).get("id"))


def base_markers(alerts: Iterable[dict]) -> set[str]:
    return {marker for alert in alerts if rule_id(alert) == BASE_RULE
            if (marker := marker_in(alert.get("full_log"))) is not None}


def positive_alert(alerts: list[dict], markers: list[str]) -> dict | None:
    candidates = [alert for alert in alerts if rule_id(alert) == CORRELATED_RULE]
    if len(candidates) != 1:
        return None
    alert = candidates[0]
    rule = alert["rule"]
    previous = alert.get("previous_output")
    if not isinstance(previous, str):
        return None
    antecedents = [marker_in(line) for line in previous.splitlines() if line.strip()]
    if (rule.get("level") != 10 or rule.get("frequency") != FREQUENCY
            or marker_in(alert.get("full_log")) != markers[-1]
            or sorted(marker or "" for marker in antecedents) != sorted(markers[:-1])
            or not set(markers[:-1]).issubset(base_markers(alerts))):
        return None
    return alert


def negative_passes(alerts: list[dict], expected: dict[str, str]) -> bool:
    return set(expected).issubset(base_markers(alerts)) and all(
        rule_id(alert) != CORRELATED_RULE for alert in alerts
    )


def wait_for(check: Callable, timeout: float, interval: float = 1.0):
    """Retry a read until it returns evidence, or raise an explicit timeout."""
    deadline = time.monotonic() + timeout
    while True:
        evidence = check()
        if evidence:
            return evidence
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise TimeoutError("no se encontro la evidencia esperada antes del timeout")
        time.sleep(min(interval, remaining))
