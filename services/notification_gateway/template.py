from __future__ import annotations

from typing import Any


def render_alert_email(payload: dict[str, Any]) -> tuple[str, str]:
    priority = str(payload.get("priority") or "UNKNOWN").upper()
    score = payload.get("priority_score")
    ioc = payload.get("ioc") or "n/a"
    trace_id = payload.get("trace_id") or "n/a"
    rule_id = payload.get("wazuh_rule_id") or "n/a"
    rule_desc = payload.get("wazuh_rule_description") or "n/a"
    rf_prob = payload.get("rf_probability")
    mbk_cluster = payload.get("mbk_cluster")
    mbk_distance = payload.get("mbk_distance")
    observed_at = payload.get("observed_at") or "n/a"

    subject = f"[SOC-LAB][{priority}] Alerta priorizada - IoC {ioc}"
    lines = [
        "SOC Laboratory Security Notification",
        "",
        f"Priority: {priority}",
        f"Score: {score if score is not None else 'n/a'}",
        "",
        f"IoC: {ioc}",
        f"Observed: {observed_at}",
        f"Trace ID: {trace_id}",
        "",
        "Wazuh:",
        f"  Rule ID: {rule_id}",
        f"  Description: {rule_desc}",
        "",
        "Analytic signals:",
        f"  RF probability: {rf_prob if rf_prob is not None else 'n/a'}",
        f"  MBK cluster: {mbk_cluster if mbk_cluster is not None else 'n/a'}",
        f"  MBK distance: {mbk_distance if mbk_distance is not None else 'n/a'}",
        "",
        "Laboratory evidence only. This message does not represent an institutional incident declaration.",
    ]
    return subject, "\n".join(lines)
