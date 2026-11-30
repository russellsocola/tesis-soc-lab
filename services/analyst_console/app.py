from __future__ import annotations

import json
import ipaddress
import os
import uuid
from pathlib import Path
from typing import Any

import psycopg
from psycopg.rows import dict_row
from fastapi import FastAPI, HTTPException, Query, Request
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from workflow import (
    WORKFLOW_VERSION,
    STATUS_NEW,
    ACTION_REQUEST_RESPONSE,
    closes_case,
    next_status,
    normalize_action,
)

APP_VERSION = "0.9.1"
SOAR_POLICY_VERSION = "soar-0.1.0-lab"
ROOT = Path(__file__).resolve().parent
STATIC = ROOT / "static"
DATABASE_URL = os.environ.get("DATABASE_URL", "postgresql://soclab:soclab_dev_only@postgres:5432/soclab")
LAB_SECURITY_MODE = "LAB_ONLY_NO_AUTH"
DEFAULT_RESPONSE_ACTION = "TEMP_BLOCK_IP"
DEFAULT_RESPONSE_TTL_SECONDS = 300
MIN_RESPONSE_TTL_SECONDS = 30
MAX_RESPONSE_TTL_SECONDS = 3600

app = FastAPI(
    title="SOC Lab Analyst Console API",
    version=APP_VERSION,
    description="Laboratory Human-in-the-Loop API with approved response requests. No production authentication/RBAC is implemented.",
)
app.mount("/static", StaticFiles(directory=str(STATIC)), name="static")


def connect():
    return psycopg.connect(DATABASE_URL, row_factory=dict_row)


def serialize(value: Any) -> Any:
    if isinstance(value, uuid.UUID):
        return str(value)
    if hasattr(value, "isoformat"):
        return value.isoformat()
    if isinstance(value, dict):
        return {k: serialize(v) for k, v in value.items()}
    if isinstance(value, list):
        return [serialize(v) for v in value]
    return value


def source_network_label(value: str) -> str:
    try:
        ip = ipaddress.ip_address(value)
    except ValueError:
        return "INVALID"
    for cidr, label in (("192.0.2.0/24","TEST-NET-1"),("198.51.100.0/24","TEST-NET-2"),("203.0.113.0/24","TEST-NET-3")):
        if ip in ipaddress.ip_network(cidr):
            return label
    if ip.is_loopback:
        return "LOOPBACK"
    if ip.is_private:
        return "RFC1918/NON-GLOBAL"
    return "GLOBAL/OTHER"

class AnalystActionRequest(BaseModel):
    action_type: str = Field(min_length=2, max_length=40)
    analyst_alias: str = Field(min_length=1, max_length=80)
    note: str | None = Field(default=None, max_length=1200)
    response_action: str | None = Field(default=None, max_length=40)
    ttl_seconds: int | None = Field(default=None, ge=MIN_RESPONSE_TTL_SECONDS, le=MAX_RESPONSE_TTL_SECONDS)


class ResponseDecisionRequest(BaseModel):
    action_type: str = Field(min_length=2, max_length=40)
    analyst_alias: str = Field(min_length=1, max_length=80)
    note: str = Field(min_length=1, max_length=1200)


@app.get("/")
def index():
    return FileResponse(STATIC / "index.html")


@app.get("/api/health")
def health():
    try:
        with connect() as conn, conn.cursor() as cur:
            cur.execute("SELECT 1 AS ok")
            cur.fetchone()
    except Exception as exc:
        raise HTTPException(status_code=503, detail=f"database unavailable: {type(exc).__name__}") from exc
    return {
        "status": "ok",
        "version": APP_VERSION,
        "workflow_version": WORKFLOW_VERSION,
        "soar_policy_version": SOAR_POLICY_VERSION,
        "security_mode": LAB_SECURITY_MODE,
    }


@app.get("/api/ingest/stats")
def ingest_stats(window_minutes: int = Query(default=15, ge=1, le=1440)):
    sql = """
    WITH recent AS (
      SELECT DISTINCT e.event_pk,e.observed_at,e.agent_id,e.rule_id,i.normalized_value
        FROM soc_events e
        JOIN ioc_observations o ON o.event_pk=e.event_pk
        JOIN iocs i ON i.ioc_id=o.ioc_id
       WHERE e.observed_at >= NOW() - (%s || ' minutes')::interval
         AND i.ioc_type='ipv4'
    )
    SELECT COUNT(*)::int AS events,
           COUNT(DISTINCT normalized_value)::int AS unique_origins,
           COUNT(DISTINCT agent_id)::int AS endpoints,
           COUNT(DISTINCT rule_id)::int AS rules,
           MIN(observed_at) AS first_seen,
           MAX(observed_at) AS last_seen
      FROM recent
    """
    with connect() as conn, conn.cursor() as cur:
        cur.execute(sql,(window_minutes,))
        return serialize(cur.fetchone())


@app.get("/api/ingest/recent")
def ingest_recent(
    window_minutes: int = Query(default=15, ge=1, le=1440),
    limit: int = Query(default=50, ge=1, le=250),
):
    sql = """
    SELECT e.trace_id,e.wazuh_event_id,e.observed_at,e.created_at AS persisted_at,
           e.agent_id,e.agent_name,e.rule_id,e.rule_level,e.rule_description,e.full_log,
           i.ioc_id,i.ioc_type,i.normalized_value,i.status AS ioc_status,
           o.extraction_method,
           p.priority_level,p.priority_score,p.prioritized_at
      FROM soc_events e
      JOIN ioc_observations o ON o.event_pk=e.event_pk
      JOIN iocs i ON i.ioc_id=o.ioc_id
      LEFT JOIN LATERAL (
          SELECT priority_level,priority_score,prioritized_at FROM priority_results x
           WHERE x.trace_id=e.trace_id AND x.ioc_id=i.ioc_id ORDER BY prioritized_at DESC LIMIT 1
      ) p ON TRUE
     WHERE e.observed_at >= NOW() - (%s || ' minutes')::interval
       AND i.ioc_type='ipv4'
     ORDER BY e.observed_at DESC,e.event_pk DESC
     LIMIT %s
    """
    with connect() as conn, conn.cursor() as cur:
        cur.execute(sql,(window_minutes,limit))
        rows=cur.fetchall()
    items=[]
    for row in rows:
        x=dict(row)
        x['source_network']=source_network_label(str(x.get('normalized_value') or ''))
        full=str(x.get('full_log') or '')
        marker=''
        token='invalid user '
        if token in full:
            marker=full.split(token,1)[1].split(' ',1)[0]
        x['demo_marker']=marker
        items.append(x)
    return {'items':serialize(items),'window_minutes':window_minutes,'limit':limit}


@app.get("/api/stats")
def stats():
    sql = """
    WITH queue AS (
      SELECT p.result_id, p.priority_level,
             COALESCE(c.current_status, 'NEW') AS workflow_status
        FROM priority_results p
        LEFT JOIN alert_cases c ON c.priority_result_id=p.result_id
    )
    SELECT
      COUNT(*)::int AS total,
      COUNT(*) FILTER (WHERE priority_level='CRITICAL')::int AS critical,
      COUNT(*) FILTER (WHERE priority_level='HIGH')::int AS high,
      COUNT(*) FILTER (WHERE priority_level='MEDIUM')::int AS medium,
      COUNT(*) FILTER (WHERE priority_level='LOW')::int AS low,
      COUNT(*) FILTER (WHERE workflow_status='NEW')::int AS new_count,
      COUNT(*) FILTER (WHERE workflow_status='VALIDATED')::int AS validated,
      COUNT(*) FILTER (WHERE workflow_status='FALSE_POSITIVE')::int AS false_positive,
      COUNT(*) FILTER (WHERE workflow_status='ESCALATED')::int AS escalated,
      COUNT(*) FILTER (WHERE workflow_status='RESPONSE_REQUESTED')::int AS response_requested
      FROM queue
    """
    with connect() as conn, conn.cursor() as cur:
        cur.execute(sql)
        return serialize(cur.fetchone())


@app.get("/api/alerts")
def list_alerts(
    priority: str | None = None,
    status: str | None = None,
    limit: int = Query(default=50, ge=1, le=200),
):
    clauses: list[str] = []
    params: list[Any] = []
    if priority:
        p = priority.upper()
        if p not in {"LOW", "MEDIUM", "HIGH", "CRITICAL"}:
            raise HTTPException(400, "invalid priority filter")
        clauses.append("p.priority_level=%s")
        params.append(p)
    if status:
        s = status.upper()
        if s not in {"NEW", "VALIDATED", "FALSE_POSITIVE", "ESCALATED", "RESPONSE_REQUESTED"}:
            raise HTTPException(400, "invalid workflow status filter")
        clauses.append("COALESCE(c.current_status,'NEW')=%s")
        params.append(s)
    where = ("WHERE " + " AND ".join(clauses)) if clauses else ""
    sql = f"""
    SELECT p.result_id, p.trace_id, p.ioc_id, i.ioc_type, i.normalized_value,
           p.priority_score, p.priority_level, p.wazuh_rule_level,
           p.rf_probability, p.mbk_anomaly_signal, p.freshness_signal, p.frequency_signal,
           p.policy_version, p.prioritized_at,
           p.result_payload #>> '{{inputs,wazuh,rule_description}}' AS rule_description,
           COALESCE(c.current_status,'NEW') AS workflow_status,
           c.case_id, c.last_action_at,
           rr.request_status AS response_status, rr.executor_mode AS response_executor_mode
      FROM priority_results p
      JOIN iocs i ON i.ioc_id=p.ioc_id
      LEFT JOIN alert_cases c ON c.priority_result_id=p.result_id
      LEFT JOIN LATERAL (
          SELECT request_status,executor_mode FROM response_requests r
           WHERE r.priority_result_id=p.result_id ORDER BY r.created_at DESC LIMIT 1
      ) rr ON TRUE
      {where}
     ORDER BY CASE p.priority_level
                WHEN 'CRITICAL' THEN 4 WHEN 'HIGH' THEN 3 WHEN 'MEDIUM' THEN 2 ELSE 1 END DESC,
              p.priority_score DESC, p.prioritized_at DESC
     LIMIT %s
    """
    params.append(limit)
    with connect() as conn, conn.cursor() as cur:
        cur.execute(sql, params)
        return {"items": serialize(cur.fetchall()), "limit": limit}


@app.get("/api/alerts/{priority_result_id}")
def alert_detail(priority_result_id: uuid.UUID):
    sql = """
    SELECT p.*, i.ioc_type, i.normalized_value, i.status AS ioc_status,
           i.first_seen, i.last_seen, i.valid_until,
           COALESCE(c.current_status,'NEW') AS workflow_status,
           c.case_id, c.opened_at, c.last_action_at, c.closed_at
      FROM priority_results p
      JOIN iocs i ON i.ioc_id=p.ioc_id
      LEFT JOIN alert_cases c ON c.priority_result_id=p.result_id
     WHERE p.result_id=%s
    """
    actions_sql = """
    SELECT action_id, analyst_alias, action_type, status_before, status_after,
           note, workflow_version, source, metadata, action_at
      FROM analyst_actions
     WHERE priority_result_id=%s
     ORDER BY action_at DESC
    """
    response_sql = """
    SELECT r.*, requester.analyst_alias AS requested_by_alias, requester.note AS request_note,
           requester.action_at AS requested_at,
           decision.decision_id, decision.decision, decision.analyst_alias AS decided_by_alias,
           decision.note AS decision_note, decision.decided_at
      FROM response_requests r
      JOIN analyst_actions requester ON requester.action_id=r.requested_by_action_id
      LEFT JOIN response_approvals decision ON decision.request_id=r.request_id
     WHERE r.priority_result_id=%s
     ORDER BY r.created_at DESC
    """
    execution_sql = """
    SELECT e.execution_id,e.request_id,e.executor_mode,e.execution_status,e.external_execution_id,
           e.result_payload,e.error_text,e.started_at,e.completed_at
      FROM response_executions e
      JOIN response_requests r ON r.request_id=e.request_id
     WHERE r.priority_result_id=%s
     ORDER BY e.started_at DESC
    """
    controls_sql = """
    SELECT t.control_id,t.request_id,t.control_type,t.target_type,t.target_value,t.active,
           t.activated_at,t.expires_at,t.deactivated_at,t.metadata
      FROM temporary_controls t
      JOIN response_requests r ON r.request_id=t.request_id
     WHERE r.priority_result_id=%s
     ORDER BY t.activated_at DESC
    """
    with connect() as conn, conn.cursor() as cur:
        cur.execute(sql, (priority_result_id,))
        row = cur.fetchone()
        if not row:
            raise HTTPException(404, "priority result not found")
        cur.execute(actions_sql, (priority_result_id,))
        actions = cur.fetchall()
        cur.execute(response_sql, (priority_result_id,))
        responses = cur.fetchall()
        cur.execute(execution_sql, (priority_result_id,))
        executions = cur.fetchall()
        cur.execute(controls_sql, (priority_result_id,))
        controls = cur.fetchall()
    return {
        "alert": serialize(row),
        "actions": serialize(actions),
        "response_requests": serialize(responses),
        "response_executions": serialize(executions),
        "temporary_controls": serialize(controls),
    }


@app.post("/api/alerts/{priority_result_id}/actions")
def create_action(priority_result_id: uuid.UUID, body: AnalystActionRequest, request: Request):
    try:
        action = normalize_action(body.action_type)
    except ValueError as exc:
        raise HTTPException(400, str(exc)) from exc
    alias = body.analyst_alias.strip()
    if not alias:
        raise HTTPException(400, "analyst_alias cannot be blank")
    note = body.note.strip() if body.note else None
    action_id = uuid.uuid4()
    response_request_id: uuid.UUID | None = None
    response_action: str | None = None
    ttl_seconds: int | None = None

    if action == ACTION_REQUEST_RESPONSE:
        response_action = (body.response_action or DEFAULT_RESPONSE_ACTION).strip().upper()
        if response_action != DEFAULT_RESPONSE_ACTION:
            raise HTTPException(400, "MVP 0.8 only supports TEMP_BLOCK_IP")
        ttl_seconds = body.ttl_seconds or DEFAULT_RESPONSE_TTL_SECONDS
        if ttl_seconds < MIN_RESPONSE_TTL_SECONDS or ttl_seconds > MAX_RESPONSE_TTL_SECONDS:
            raise HTTPException(400, f"ttl_seconds must be between {MIN_RESPONSE_TTL_SECONDS} and {MAX_RESPONSE_TTL_SECONDS}")

    with connect() as conn:
        with conn.cursor() as cur:
            cur.execute(
                """
                SELECT p.result_id,p.ioc_id,i.ioc_type,i.normalized_value
                  FROM priority_results p JOIN iocs i ON i.ioc_id=p.ioc_id
                 WHERE p.result_id=%s
                """,
                (priority_result_id,),
            )
            priority_row = cur.fetchone()
            if not priority_row:
                raise HTTPException(404, "priority result not found")
            if action == ACTION_REQUEST_RESPONSE and priority_row["ioc_type"] != "ipv4":
                raise HTTPException(409, "MVP 0.8 response execution supports IPv4 IoCs only")

            cur.execute(
                "SELECT case_id, current_status FROM alert_cases WHERE priority_result_id=%s FOR UPDATE",
                (priority_result_id,),
            )
            case = cur.fetchone()
            if case:
                case_id = case["case_id"]
                before = case["current_status"]
            else:
                case_id = uuid.uuid4()
                before = STATUS_NEW
                cur.execute(
                    "INSERT INTO alert_cases(case_id,priority_result_id,current_status) VALUES (%s,%s,%s)",
                    (case_id, priority_result_id, before),
                )
            try:
                after = next_status(before, action)
            except ValueError as exc:
                raise HTTPException(409, str(exc)) from exc

            if before == "RESPONSE_REQUESTED" or action == ACTION_REQUEST_RESPONSE:
                cur.execute("""
                    SELECT 1 FROM response_requests WHERE case_id=%s AND request_status='PENDING_APPROVAL'
                """, (case_id,))
                if cur.fetchone():
                    raise HTTPException(409, "Resolve the pending response request first")

            client_address = request.client.host if request.client else None
            user_agent = request.headers.get("user-agent", "")[:500] or None
            metadata = {
                "soar_executed": False,
                "scope": "MVP_0.8_HITL_APPROVAL",
                "soar_request_created": action == ACTION_REQUEST_RESPONSE,
            }
            cur.execute(
                """
                INSERT INTO analyst_actions(
                    action_id,case_id,priority_result_id,analyst_alias,action_type,
                    status_before,status_after,note,workflow_version,source,
                    client_address,user_agent,metadata
                ) VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,'SOC_ANALYST_CONSOLE',%s,%s,%s::jsonb)
                """,
                (
                    action_id, case_id, priority_result_id, alias, action, before, after, note,
                    WORKFLOW_VERSION, client_address, user_agent, json.dumps(metadata),
                ),
            )

            if action == ACTION_REQUEST_RESPONSE:
                response_request_id = uuid.uuid4()
                cur.execute(
                    """
                    INSERT INTO response_requests(
                        request_id,priority_result_id,case_id,requested_by_action_id,
                        requested_action,target_type,target_value,requested_ttl_seconds,
                        approval_source,approval_workflow_version,soar_policy_version,request_status
                    ) VALUES (%s,%s,%s,%s,%s,%s,%s,%s,'HUMAN_IN_THE_LOOP',%s,%s,'PENDING_APPROVAL')
                    """,
                    (
                        response_request_id, priority_result_id, case_id, action_id,
                        response_action, priority_row["ioc_type"], priority_row["normalized_value"], ttl_seconds,
                        WORKFLOW_VERSION, SOAR_POLICY_VERSION,
                    ),
                )
                cur.execute(
                    "UPDATE analyst_actions SET metadata=metadata || %s::jsonb WHERE action_id=%s",
                    (json.dumps({"response_request_id": str(response_request_id)}), action_id),
                )

            cur.execute(
                """
                UPDATE alert_cases
                   SET current_status=%s,
                       last_action_at=NOW(),
                       updated_at=NOW(),
                       closed_at=CASE WHEN %s THEN NOW() ELSE NULL END
                 WHERE case_id=%s
                """,
                (after, closes_case(after), case_id),
            )
        conn.commit()

    return {
        "action_id": str(action_id),
        "case_id": str(case_id),
        "priority_result_id": str(priority_result_id),
        "action_type": action,
        "status_before": before,
        "status_after": after,
        "workflow_version": WORKFLOW_VERSION,
        "soar_executed": False,
        "response_request_id": str(response_request_id) if response_request_id else None,
        "response_action": response_action,
        "request_status": "PENDING_APPROVAL" if response_request_id else None,
        "ttl_seconds": ttl_seconds,
        "soar_policy_version": SOAR_POLICY_VERSION if response_request_id else None,
    }


RESPONSE_DECISIONS = {
    "APPROVE_RESPONSE": "APPROVED_PENDING_DISPATCH",
    "REJECT_RESPONSE": "REJECTED",
}


@app.post("/api/alerts/{priority_result_id}/response-requests/{request_id}/decision")
def decide_response(priority_result_id: uuid.UUID, request_id: uuid.UUID, body: ResponseDecisionRequest):
    action = body.action_type.strip().upper()
    alias = body.analyst_alias.strip()
    note = (body.note or "").strip()
    if action not in RESPONSE_DECISIONS or not alias or not note:
        raise HTTPException(400, "Approval or rejection requires an explicit alias and note")

    with connect() as conn, conn.cursor() as cur:
        # Lock the case first, in the same order as the alert action handler.
        cur.execute("SELECT case_id FROM alert_cases WHERE priority_result_id=%s FOR UPDATE",
                    (priority_result_id,))
        case = cur.fetchone()
        if not case:
            raise HTTPException(404, "Response request not found for this alert")
        cur.execute("""
            SELECT r.request_status, a.analyst_alias AS requested_by_alias
              FROM response_requests r
              JOIN analyst_actions a ON a.action_id=r.requested_by_action_id
             WHERE r.request_id=%s AND r.priority_result_id=%s AND r.case_id=%s FOR UPDATE OF r
        """, (request_id, priority_result_id, case["case_id"]))
        row = cur.fetchone()
        if not row:
            raise HTTPException(404, "Response request not found for this alert")
        if row["request_status"] != "PENDING_APPROVAL":
            raise HTTPException(409, "Response request is no longer pending approval")
        if action == "APPROVE_RESPONSE" and alias.casefold() == row["requested_by_alias"].strip().casefold():
            raise HTTPException(400, "Approval requires an alias different from the requester")

        decision_id = uuid.uuid4()
        cur.execute("""
            INSERT INTO response_approvals(decision_id,request_id,decision,analyst_alias,note)
            VALUES (%s,%s,%s,%s,%s)
            RETURNING decided_at
        """, (decision_id, request_id, action, alias, note))
        decided_at = cur.fetchone()["decided_at"]
        status = RESPONSE_DECISIONS[action]
        cur.execute("""
            UPDATE response_requests
               SET request_status=%s, updated_at=%s,
                   completed_at=CASE WHEN %s='REJECTED' THEN %s ELSE completed_at END
             WHERE request_id=%s AND request_status='PENDING_APPROVAL'
        """, (status, decided_at, status, decided_at, request_id))
        if cur.rowcount != 1:
            raise HTTPException(409, "Response request is no longer pending approval")
        conn.commit()

    return serialize({
        "request_id": request_id, "priority_result_id": priority_result_id, "case_id": case["case_id"],
        "decision_id": decision_id, "decision": action, "decided_by_alias": alias,
        "decision_note": note, "decided_at": decided_at, "request_status": status,
    })
