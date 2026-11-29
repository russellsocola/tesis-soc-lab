"""Read-only verifier for a human review carried out in Analyst Console."""
from __future__ import annotations

from datetime import datetime
from uuid import UUID

SCOPE = "LAB_ENGINEERING"
SECURITY = "LAB_ONLY_NO_AUTH"
TARGETS = {"VALIDATE": "VALIDATED", "ESCALATE": "ESCALATED", "MARK_FALSE_POSITIVE": "FALSE_POSITIVE"}
EFFECTS = {"response_requests": "request_id", "response_executions": "execution_id",
           "temporary_controls": "control_id"}
ACTION_FIELDS = ("action_id", "analyst_alias", "action_type", "status_before", "status_after",
                 "note", "workflow_version", "source", "metadata")
KEYS = ("result_id", "trace_id", "ioc_id")
EVIDENCE_ERROR = "EVIDENCIA_ANALITICA_CAMBIO_DURANTE_REVISION"


def require(condition: bool, detail: str) -> None:
    if not condition:
        raise ValueError(detail)


def time_of(value: str) -> datetime:
    require(isinstance(value, str) and bool(value), "Timestamp ausente")
    parsed = datetime.fromisoformat(value)
    require(parsed.tzinfo is not None, "Timestamp sin zona horaria")
    return parsed


def ids(alert: dict) -> tuple[str, ...]:
    return tuple(str(UUID(alert[key])) for key in KEYS)


def evidence(alert: dict) -> dict:
    result, trace, ioc = ids(alert)
    payload = alert["result_payload"]
    require((payload["result_id"], payload["trace_id"], payload["ioc_id"]) == (result, trace, ioc),
            "El payload no corresponde a la alerta")
    inputs, priority = payload["inputs"], payload["priority"]
    wazuh, rf, mbk = (inputs[key] for key in ("wazuh", "random_forest", "mini_batch_kmeans"))
    for key, section, fields in (
        ("Wazuh", wazuh, ("rule_id", "rule_level", "rule_description")),
        ("RF", rf, ("result_id", "predicted_class", "malicious_probability", "model_version")),
        ("MBK", mbk, ("result_id", "cluster_id", "distance_to_centroid", "anomaly_signal", "model_version")),
        ("Priority", priority, ("score", "level", "policy_version", "component_points")),
    ):
        require(all(field in section and section[field] is not None for field in fields), f"{key}: evidencia incompleta")
    require(all(priority["component_points"].get(key) is not None for key in
                ("wazuh", "random_forest", "mini_batch_kmeans", "freshness", "frequency")),
            "Contribuciones de prioridad incompletas")
    require((rf["result_id"], mbk["result_id"]) == (alert["rf_result_id"], alert["cluster_result_id"]),
            "Las referencias RF y MBK difieren de la fila priorizada")
    require(priority["level"] == alert["priority_level"] and priority["policy_version"] == alert["policy_version"]
            and float(priority["score"]) == float(alert["priority_score"]),
            "La prioridad del payload difiere de las columnas SQL")
    require(wazuh["rule_level"] == alert["wazuh_rule_level"]
            and rf["malicious_probability"] == alert["rf_probability"]
            and mbk["anomaly_signal"] == alert["mbk_anomaly_signal"],
            "Las senales del payload difieren de las columnas SQL")
    require(payload["normalized_value"] == alert["normalized_value"], "IoC normalizado distinto en el payload")
    return {**dict(zip(KEYS, (result, trace, ioc))),
            "normalized_value": alert["normalized_value"], "wazuh": wazuh, "rf": rf,
            "mbk": mbk, "priority": priority, "wazuh_event_id": payload["wazuh_event_id"]}


def effect_ids(detail: dict) -> dict[str, frozenset]:
    return {name: frozenset(row[id_key] for row in detail[name]) for name, id_key in EFFECTS.items()}


def baseline(detail: dict, sql: dict, expected: dict) -> dict:
    alert = detail["alert"]
    before = evidence(alert)
    require(ids(alert) == ids(expected), "priority_result_id, trace_id o ioc_id distinto")
    require(before == evidence(sql["alert"]), "La evidencia inicial API y PostgreSQL difiere")
    level = before["priority"]["level"]
    require(level in {"HIGH", "CRITICAL"}, f"NO-GO: prioridad minima requerida: HIGH; nivel real {level}")
    require(alert["workflow_status"] == sql["alert"]["workflow_status"] == "NEW", "La alerta no esta en NEW")
    case_id = alert.get("case_id")
    require(case_id == sql["alert"].get("case_id"), "Caso inicial distinto entre API y PostgreSQL")
    require({row["action_id"] for row in detail["actions"]} ==
            {row["action_id"] for row in sql["actions"]}, "Historial inicial distinto")
    effects = effect_ids(detail)
    require(effects == effect_ids(sql) and not any(effects.values()), "Hay efectos SOAR previos para la alerta")
    return {"evidence": before, "case_id": case_id, "effects": effects,
            "action_ids": frozenset(row["action_id"] for row in detail["actions"])}


def fresh_action(before: dict, after: dict, started: datetime, *, false_positive: bool = False) -> dict | None:
    alert = after["alert"]
    try:
        current_evidence = evidence(alert)
    except (KeyError, TypeError, ValueError) as exc:
        raise ValueError(EVIDENCE_ERROR) from exc
    require(current_evidence == before["evidence"], EVIDENCE_ERROR)
    effects = effect_ids(after)
    for name, existing in before["effects"].items():
        require(effects[name] == existing, f"Efecto SOAR detectado: {name}")
    new = [row for row in after["actions"] if row["action_id"] not in before["action_ids"]]
    if not new:
        return None
    require(len(new) == 1, "Se esperaba una sola decision nueva")
    action = new[0]
    require(time_of(action["action_at"]) > started, "Accion historica: anterior al inicio de revision")
    case_id = alert.get("case_id")
    require(bool(case_id) and (before["case_id"] is None or case_id == before["case_id"]), "Caso distinto")
    valid = {"MARK_FALSE_POSITIVE"} if false_positive else {"VALIDATE", "ESCALATE"}
    kind = action["action_type"]
    require(kind in valid, f"Accion fuera del escenario CUS-4: {kind}")
    require(action["status_before"] == "NEW" and action["status_after"] == alert["workflow_status"] == TARGETS[kind],
            "Transicion HITL incorrecta")
    alias = (action["analyst_alias"] or "").strip()
    note = (action["note"] or "").strip()
    require(bool(alias) and alias.lower() != "analyst-lab", "Ingrese un alias explicito para la demo")
    require(bool(note), "Motivo obligatorio para la demo")
    require(not alias.lower().startswith("soclab-test-") and not note.lower().startswith("automated mvp"),
            "El smoke automatizado no constituye una decision humana")
    require(action["source"] == "SOC_ANALYST_CONSOLE"
            and action["workflow_version"] == "hitl-0.1.0-lab"
            and action["metadata"].get("soar_executed") is False
            and action["metadata"].get("soar_request_created") is False,
            "Origen, workflow HITL o metadata SOAR incompatibles")
    if false_positive:
        require(time_of(alert["closed_at"]) >= time_of(action["action_at"]), "El falso positivo no cerro el caso")
    else:
        require(alert.get("closed_at") is None, "La decision no debia cerrar el caso")
    return action


def compare_sql(before: dict, detail: dict, sql: dict, action: dict, started: datetime,
                *, false_positive: bool = False) -> None:
    same = fresh_action(before, sql, started, false_positive=false_positive)
    require(same is not None, "PostgreSQL: falta la decision nueva")
    alert, sql_alert = detail["alert"], sql["alert"]
    require(sql_alert["case_id"] == alert["case_id"] == same["case_id"], "case_id SQL/API distinto")
    require(same["priority_result_id"] == alert["result_id"], "priority_result_id SQL/API distinto")
    require(all(same[key] == action[key] for key in ACTION_FIELDS)
            and time_of(same["action_at"]) == time_of(action["action_at"]),
            "La accion SQL difiere del historial API")
    if false_positive:
        require(time_of(sql_alert["closed_at"]) == time_of(alert["closed_at"]), "closed_at SQL/API distinto")
