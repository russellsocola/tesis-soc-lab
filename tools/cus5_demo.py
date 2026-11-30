"""Evidence validators for the manual CUS-5 lab workflow."""
from __future__ import annotations

import ipaddress
import re
from uuid import UUID

from tools import cus4_demo as review
from tools.cus4_demo import time_of

REQUESTED = "soc.actions.requested"
RESULTS = "soc.actions.results"
LABELS = "LAB_ENGINEERING | LAB_ONLY_NO_AUTH | TEST-NET | NO_REAL_FIREWALL_BLOCKING"
TEST_NETS = tuple(map(ipaddress.ip_network, ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24")))
SENSITIVE_KEY = re.compile(r"token|authorization|secret|credential|apikey|password")
SENSITIVE_TEXT = re.compile(
    r"(?i)\b(?:callback[ _-]*token|authorization|secret|credential|api[ _-]*key|password)\s*[:=]"
    r"|\bbearer\s+\S+|\b(?:AKIA|ASIA)[A-Z0-9]{16}\b|-----BEGIN [A-Z ]*PRIVATE KEY-----"
)


class EvidenceError(ValueError):
    pass


def require(condition, message):
    if not condition:
        raise EvidenceError(message)


def clean(value):
    if isinstance(value, dict):
        for key, item in value.items():
            normalized = re.sub(r"[^a-z0-9]", "", key.lower())
            require(not SENSITIVE_KEY.search(normalized), "EVIDENCIA_SENSIBLE")
            clean(item)
    elif isinstance(value, list):
        for item in value:
            clean(item)
    elif isinstance(value, str):
        require(not SENSITIVE_TEXT.search(value), "EVIDENCIA_SENSIBLE")


def normalize_timestamps(row):
    return {key: time_of(value) if value is not None and key.endswith("_at") else value
            for key, value in row.items()}


def pair(api, sql):
    clean(api)
    clean(sql)
    require(review.ids(api["alert"]) == review.ids(sql["alert"])
            and api["alert"]["case_id"] == sql["alert"]["case_id"]
            and api["alert"]["workflow_status"] == sql["alert"]["workflow_status"],
            "Identidad o estado del caso distinto entre API y PostgreSQL")
    for name, key in (("actions", "action_id"), ("response_requests", "request_id"),
                      ("response_executions", "execution_id"), ("temporary_controls", "control_id")):
        # The auditor also sees the saved request payload, beyond the public API fields.
        require([normalize_timestamps(row) for row in sorted(api[name], key=lambda row: row[key])]
                == [normalize_timestamps({k: v for k, v in row.items() if k != "request_payload"})
                    for row in sorted(sql[name], key=lambda row: row[key])],
                f"EVIDENCIA_PARCIAL: API y PostgreSQL difieren en {name}")
    return {**api, "response_executions": sql["response_executions"]}


def fresh_alert(target, detail, started, ip):
    alert = detail["alert"]
    require(review.ids(alert) == review.ids(target), "priority_result_id, trace_id o ioc_id incorrecto")
    require(time_of(alert["prioritized_at"]) >= started, "Alerta historica")
    require(alert["normalized_value"] == ip and alert["ioc_type"] == "ipv4"
            and any(ipaddress.ip_address(ip) in net for net in TEST_NETS), "Destino fuera de TEST-NET")
    require(alert["priority_level"] in {"HIGH", "CRITICAL"}, "Prioridad minima requerida: HIGH")
    require(alert["workflow_status"] == "NEW" and not detail["actions"] and not detail["response_requests"]
            and not detail["response_executions"] and not detail["temporary_controls"],
            "La alerta inicial debe estar en NEW sin historial ni efectos")


def identity(target, detail, case_id=None):
    alert = detail["alert"]
    require(review.ids(alert) == review.ids(target), "Identidad de alerta distinta")
    if case_id is not None:
        require(alert["case_id"] == case_id, "case_id distinto")


def human(alias, note):
    alias = (alias or "").strip()
    require(bool(alias) and alias.casefold() != "analyst-lab" and not alias.casefold().startswith("soclab-")
            and bool((note or "").strip()) and not note.strip().casefold().startswith("automated"),
            "Alias explicito y nota humana obligatorios")


def action(row, kind, previous, current, cut):
    require((row["action_type"], row["status_before"], row["status_after"], row["source"])
            == (kind, previous, current, "SOC_ANALYST_CONSOLE"), "Transicion HITL incorrecta")
    require(time_of(row["action_at"]) > cut, "Accion anterior al inicio de la fase")
    UUID(row["action_id"])
    human(row["analyst_alias"], row["note"])


def validation(detail, cut):
    if not detail["actions"]:
        return None
    require(len(detail["actions"]) == 1 and detail["alert"]["workflow_status"] == "VALIDATED",
            "Se requiere un caso VALIDATED por una unica accion nueva")
    require(not detail["response_requests"] and not detail["response_executions"]
            and not detail["temporary_controls"], "Efectos SOAR durante VALIDATE")
    validated = detail["actions"][0]
    action(validated, "VALIDATE", "NEW", "VALIDATED", cut)
    UUID(detail["alert"]["case_id"])
    return validated


def pending(detail, validation_event, cut, ip):
    if len(detail["actions"]) == 1 and not detail["response_requests"]:
        require(detail["alert"]["workflow_status"] == "VALIDATED" and detail["actions"][0] == validation_event,
                "La validacion observada cambio")
        return None
    require(len(detail["actions"]) == 2 and validation_event in detail["actions"]
            and detail["alert"]["workflow_status"] == "RESPONSE_REQUESTED", "Historial de solicitud inesperado")
    requester, = [row for row in detail["actions"] if row != validation_event]
    action(requester, "REQUEST_RESPONSE", "VALIDATED", "RESPONSE_REQUESTED", cut)
    require(requester["analyst_alias"] == validation_event["analyst_alias"], "El solicitante debe conservar su alias")
    require(len(detail["response_requests"]) == 1, "Se esperaba una unica solicitud")
    request = detail["response_requests"][0]
    UUID(request["request_id"])
    require(request["requested_by_action_id"] == requester["action_id"]
            and requester["metadata"].get("response_request_id") == request["request_id"]
            and request["requested_by_alias"] == requester["analyst_alias"]
            and request["request_note"] == requester["note"]
            and time_of(request["requested_at"]) == time_of(requester["action_at"])
            and request["case_id"] == detail["alert"]["case_id"]
            and request["priority_result_id"] == detail["alert"]["result_id"],
            "La solicitud no corresponde a su accion o caso")
    require(request["requested_action"] == "TEMP_BLOCK_IP" and request["target_type"] == "ipv4"
            and request["target_value"] == ip and 30 <= request["requested_ttl_seconds"] <= 3600,
            "Accion, destino o TTL fuera de contrato")
    gate(detail, request)
    return request


def exact_request(detail, expected):
    rows = detail["response_requests"]
    require(len(rows) == 1 and all(rows[0][key] == expected[key] for key in (
        "request_id", "priority_result_id", "case_id", "requested_by_action_id", "requested_by_alias",
        "request_note", "requested_at", "requested_action", "target_type", "target_value",
        "requested_ttl_seconds",
    )), "request_id o identidad de solicitud distinta")
    return rows[0]


def no_dispatch(detail, request):
    require(not detail["response_executions"] and not detail["temporary_controls"]
            and request["dispatch_attempts"] == 0 and request["external_execution_id"] is None
            and request["dispatched_at"] is None and request["executor_mode"] is None,
            "Se detecto despacho sin autorizacion")


def gate(detail, expected):
    request = exact_request(detail, expected)
    require(request["request_status"] == "PENDING_APPROVAL" and request["decision_id"] is None,
            "El gate requiere PENDING_APPROVAL sin decision")
    no_dispatch(detail, request)


def decision(detail, expected, cut, reject=False):
    row = exact_request(detail, expected)
    if row["request_status"] == "PENDING_APPROVAL":
        gate(detail, expected)
        return None
    require(row["request_status"] != "OUTCOME_UNKNOWN", "RECONCILIATION_REQUIRED")
    kind = "REJECT_RESPONSE" if reject else "APPROVE_RESPONSE"
    require(row["decision"] == kind and bool(row["decision_id"]), "Decision ausente o de otra solicitud")
    UUID(row["decision_id"])
    human(row["decided_by_alias"], row["decision_note"])
    if not reject:
        require(row["decided_by_alias"].strip().casefold() != row["requested_by_alias"].strip().casefold(),
                "El aprobador debe usar otro alias")
    require(time_of(row["decided_at"]) > cut, "Decision anterior a la observacion del gate")
    allowed = {"REJECTED"} if reject else {"APPROVED_PENDING_DISPATCH", "DISPATCHING", "DISPATCHED",
                                         "SUCCEEDED", "FAILED"}
    require(row["request_status"] in allowed, "Estado incompatible con la decision")
    if reject:
        no_dispatch(detail, row)
    elif row["request_status"] == "APPROVED_PENDING_DISPATCH":
        no_dispatch(detail, row)
    return row


def execution(detail, request):
    status = request["request_status"]
    require(status != "OUTCOME_UNKNOWN", "RECONCILIATION_REQUIRED")
    require(status != "FAILED", "Shuffle termino en FAILED")
    rows = detail["response_executions"]
    require(len(rows) <= 1 and request["dispatch_attempts"] <= 1 and not detail["temporary_controls"],
            "Ejecucion duplicada o control local inesperado")
    if status != "SUCCEEDED":
        return None
    require(len(rows) == request["dispatch_attempts"] == 1, "EVIDENCIA_PARCIAL: falta ejecucion SQL")
    run = rows[0]
    require(run["request_id"] == request["request_id"] and run["execution_status"] == "SUCCEEDED"
            and run["executor_mode"] == request["executor_mode"] == "SHUFFLE_WEBHOOK",
            "Resultado SQL ajeno o incompatible")
    # A fast callback can win before the HTTP acknowledgement fills dispatched_at.
    if request["dispatched_at"] is None or not run["external_execution_id"]:
        return None
    require(run["external_execution_id"] == request["external_execution_id"],
            "EVIDENCIA_PARCIAL: ID externo Shuffle inconsistente")
    UUID(run["execution_id"])
    require(time_of(run["started_at"]) >= time_of(request["decided_at"])
            and time_of(request["dispatched_at"]) == time_of(run["started_at"])
            and time_of(run["completed_at"]) == time_of(request["completed_at"])
            and time_of(run["completed_at"]) >= time_of(run["started_at"]),
            "Timestamps de despacho y callback inconsistentes")
    return run


def kafka_events(captured, target, request, run):
    for topic in (REQUESTED, RESULTS):
        records = captured[topic]
        require(len(records) == 1, f"EVIDENCIA_PARCIAL: {topic} ausente o duplicado")
        event = records[0]
        clean(event)
        require(all(event[key] == value for key, value in (
            ("request_id", request["request_id"]), ("execution_id", run["execution_id"]),
            ("priority_result_id", target["result_id"]), ("case_id", request["case_id"]),
            ("trace_id", target["trace_id"]), ("ioc_id", target["ioc_id"]),
        )), "Identidad Kafka no coincide con PostgreSQL")
        require(event["executor_mode"] == "SHUFFLE_WEBHOOK"
                and event["approval"]["decision_id"] == request["decision_id"]
                and event["approval"]["action_id"] == request["requested_by_action_id"]
                and event["approval"]["approved_by_alias"] == request["decided_by_alias"],
                "Aprobacion Kafka distinta")
        require(event["response"]["action"] == request["requested_action"]
                and event["response"]["target_value"] == request["target_value"]
                and event["response"]["ttl_seconds"] == request["requested_ttl_seconds"],
                "Accion Kafka distinta")
    requested, result = captured[REQUESTED][0], captured[RESULTS][0]
    require(requested["status"] == "DISPATCHING" and requested == run["request_payload"]
            and result["status"] == "SUCCEEDED"
            and result["external_execution_id"] == run["external_execution_id"]
            and result["result"].get("lab_only") is True
            and result == run["result_payload"],
            "EVIDENCIA_PARCIAL: resultado Kafka y callback persistido no coinciden")
