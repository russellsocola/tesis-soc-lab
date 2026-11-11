from __future__ import annotations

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
    closes_case,
    next_status,
    normalize_action,
)

APP_VERSION = "0.7.0"
ROOT = Path(__file__).resolve().parent
STATIC = ROOT / "static"
DATABASE_URL = os.environ.get("DATABASE_URL", "postgresql://soclab:soclab_dev_only@postgres:5432/soclab")
LAB_SECURITY_MODE = "LAB_ONLY_NO_AUTH"

app = FastAPI(
    title="SOC Lab Analyst Console API",
    version=APP_VERSION,
    description="Laboratory Human-in-the-Loop API. No production authentication/RBAC is implemented in MVP 0.7.",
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


class AnalystActionRequest(BaseModel):
    action_type: str = Field(min_length=2, max_length=40)
    analyst_alias: str = Field(min_length=1, max_length=80)
    note: str | None = Field(default=None, max_length=1200)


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
        "security_mode": LAB_SECURITY_MODE,
    }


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
           c.case_id, c.last_action_at
      FROM priority_results p
      JOIN iocs i ON i.ioc_id=p.ioc_id
      LEFT JOIN alert_cases c ON c.priority_result_id=p.result_id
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
           note, workflow_version, source, action_at
      FROM analyst_actions
     WHERE priority_result_id=%s
     ORDER BY action_at DESC
    """
    with connect() as conn, conn.cursor() as cur:
        cur.execute(sql, (priority_result_id,))
        row = cur.fetchone()
        if not row:
            raise HTTPException(404, "priority result not found")
        cur.execute(actions_sql, (priority_result_id,))
        actions = cur.fetchall()
    return {"alert": serialize(row), "actions": serialize(actions)}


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

    with connect() as conn:
        with conn.cursor() as cur:
            cur.execute("SELECT result_id FROM priority_results WHERE result_id=%s", (priority_result_id,))
            if not cur.fetchone():
                raise HTTPException(404, "priority result not found")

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

            client_address = request.client.host if request.client else None
            user_agent = request.headers.get("user-agent", "")[:500] or None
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
                    WORKFLOW_VERSION, client_address, user_agent,
                    '{"soar_executed":false,"scope":"MVP_0.7_HITL_ONLY"}',
                ),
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
    }
