from __future__ import annotations

import datetime as dt
import hashlib
import json
import uuid
from typing import Any

SCHEMA_VERSION = "0.2.0"


def _text(value: Any) -> str:
    if value is None:
        return ""
    if isinstance(value, (str, int, float, bool)):
        return str(value)
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def stable_trace_id(alert: dict[str, Any]) -> str:
    """Create a deterministic trace id from fields stable inside one Wazuh alert."""
    agent = alert.get("agent") or {}
    rule = alert.get("rule") or {}
    material = "|".join(
        [
            _text(alert.get("id")),
            _text(alert.get("timestamp")),
            _text(agent.get("id")),
            _text(agent.get("name")),
            _text(rule.get("id")),
            _text(alert.get("full_log")),
        ]
    )
    digest = hashlib.sha256(material.encode("utf-8", errors="replace")).hexdigest()
    return str(uuid.uuid5(uuid.NAMESPACE_URL, f"soclab:wazuh:{digest}"))


def build_envelope(alert: dict[str, Any]) -> dict[str, Any]:
    agent = alert.get("agent") or {}
    rule = alert.get("rule") or {}
    decoder = alert.get("decoder") or {}
    trace_id = stable_trace_id(alert)
    now = dt.datetime.now(dt.timezone.utc).isoformat().replace("+00:00", "Z")

    return {
        "schema_version": SCHEMA_VERSION,
        "trace_id": trace_id,
        "event_id": _text(alert.get("id")) or trace_id,
        "source": "wazuh",
        "observed_at": alert.get("timestamp"),
        "published_at": now,
        "agent": {
            "id": agent.get("id"),
            "name": agent.get("name"),
            "ip": agent.get("ip"),
        },
        "rule": {
            "id": rule.get("id"),
            "level": rule.get("level"),
            "description": rule.get("description"),
            "groups": rule.get("groups") or [],
            "mitre": rule.get("mitre") or {},
        },
        "decoder": decoder,
        "location": alert.get("location"),
        "data": alert.get("data") or {},
        "full_log": alert.get("full_log"),
        "wazuh": {
            "manager": alert.get("manager") or {},
            "cluster": alert.get("cluster") or {},
            "input": alert.get("input") or {},
        },
        "raw": alert,
    }
