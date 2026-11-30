from __future__ import annotations

import datetime as dt
import hmac
import json
import logging
import os
import threading
import urllib.error
import urllib.request
import uuid
from contextlib import asynccontextmanager
from typing import Any

import psycopg
from psycopg.rows import dict_row
from fastapi import FastAPI, Header, HTTPException
from kafka import KafkaProducer
from pydantic import BaseModel, Field

from soar_policy import SOAR_POLICY_VERSION, build_audit_payload, build_shuffle_payload, normalize_mode

APP_VERSION = "0.8.0"
DATABASE_URL = os.environ.get("DATABASE_URL", "postgresql://soclab:soclab_dev_only@postgres:5432/soclab")
KAFKA_BOOTSTRAP_SERVERS = os.environ.get("KAFKA_BOOTSTRAP_SERVERS", "kafka:29092")
REQUEST_TOPIC = os.environ.get("KAFKA_REQUEST_TOPIC", "soc.actions.requested")
RESULT_TOPIC = os.environ.get("KAFKA_RESULT_TOPIC", "soc.actions.results")
SOAR_MODE = normalize_mode(os.environ.get("SOAR_EXECUTION_MODE", "LAB_SIMULATOR"))
SHUFFLE_WEBHOOK_URL = os.environ.get("SHUFFLE_WEBHOOK_URL", "").strip()
SHUFFLE_AUTH_HEADER = os.environ.get("SHUFFLE_WEBHOOK_AUTH_HEADER", "").strip()
SHUFFLE_AUTH_VALUE = os.environ.get("SHUFFLE_WEBHOOK_AUTH_VALUE", "").strip()

GATEWAY_PUBLIC_URL = os.environ.get("SOAR_GATEWAY_PUBLIC_URL", "http://host.docker.internal:8091").rstrip("/")
POLL_INTERVAL_SECONDS = max(0.2, float(os.environ.get("SOAR_POLL_INTERVAL_SECONDS", "1.0")))
LOG_LEVEL = os.environ.get("LOG_LEVEL", "INFO").upper()

logging.basicConfig(level=getattr(logging, LOG_LEVEL, logging.INFO), format="%(asctime)s %(levelname)s %(message)s")
log = logging.getLogger("soclab-soar")

stop_event = threading.Event()
worker_thread: threading.Thread | None = None
producer: KafkaProducer | None = None


def callback_token() -> str:
    return os.environ.get("SOAR_CALLBACK_TOKEN", "soclab-dev-callback-token").strip()


def connect_db():
    return psycopg.connect(DATABASE_URL, row_factory=dict_row)


def json_default(value: Any):
    if isinstance(value, uuid.UUID):
        return str(value)
    if isinstance(value, (dt.datetime, dt.date)):
        return value.isoformat()
    raise TypeError(type(value).__name__)


def get_producer() -> KafkaProducer:
    global producer
    if producer is None:
        producer = KafkaProducer(
            bootstrap_servers=[x.strip() for x in KAFKA_BOOTSTRAP_SERVERS.split(",") if x.strip()],
            key_serializer=lambda v: v.encode("utf-8") if isinstance(v, str) else v,
            value_serializer=lambda v: json.dumps(v, default=json_default, separators=(",", ":")).encode("utf-8"),
            acks="all",
            enable_idempotence=True,
            retries=10,
            request_timeout_ms=15000,
            bootstrap_timeout_ms=10000,
        )
    return producer


def publish(topic: str, key: str, payload: dict[str, Any]) -> None:
    try:
        future = get_producer().send(topic, key=key, value=payload)
        future.get(timeout=15)
    except Exception as exc:
        log.warning("Kafka publish failed topic=%s key=%s error_type=%s", topic, key, type(exc).__name__)


def audit_payload(row: dict[str, Any]) -> dict[str, Any]:
    payload = {
        **build_audit_payload(row),
        "case_id": str(row["case_id"]),
        "execution_id": str(row["execution_id"]),
        "executor_mode": row["executor_mode"],
        "status": "DISPATCHING",
        "requested_at": row["requested_at"].isoformat(),
        "approved_at": row["approved_at"].isoformat(),
        "started_at": row["started_at"].isoformat(),
        "scope": "LAB_ENGINEERING",
        "safety": "NO_REAL_FIREWALL_BLOCKING",
    }
    payload["approval"].update(
        decision_id=str(row["decision_id"]),
        approved_by_alias=row["approved_by_alias"],
    )
    token = callback_token()
    return safe_callback_result(payload, token) if token else payload


def audit_result(row: dict[str, Any], status: str, **fields: Any) -> dict[str, Any]:
    return {**audit_payload(row), "status": status, **fields}


def fetch_claimable() -> dict[str, Any] | None:
    with connect_db() as conn:
        with conn.cursor() as cur:
            cur.execute(
                """
                SELECT r.*, p.trace_id, p.ioc_id, a.analyst_alias, a.action_at AS requested_at,
                       approval.decision_id, approval.analyst_alias AS approved_by_alias,
                       approval.decided_at AS approved_at
                  FROM response_requests r
                  JOIN priority_results p ON p.result_id=r.priority_result_id
                  JOIN analyst_actions a ON a.action_id=r.requested_by_action_id
                  JOIN response_approvals approval ON approval.request_id=r.request_id
                       AND approval.decision='APPROVE_RESPONSE'
                 WHERE r.request_status='APPROVED_PENDING_DISPATCH'
                   AND NOT EXISTS (
                       SELECT 1 FROM response_executions e WHERE e.request_id=r.request_id
                   )
                 ORDER BY r.created_at
                 FOR UPDATE OF r SKIP LOCKED
                 LIMIT 1
                """
            )
            row = cur.fetchone()
            if not row:
                return None
            cur.execute(
                """
                UPDATE response_requests
                   SET request_status='DISPATCHING', executor_mode=%s,
                       dispatch_attempts=dispatch_attempts+1, updated_at=NOW()
                 WHERE request_id=%s
                """,
                (SOAR_MODE, row["request_id"]),
            )
            row.update(executor_mode=SOAR_MODE, execution_id=uuid.uuid4(),
                       dispatch_attempts=row["dispatch_attempts"] + 1,
                       started_at=dt.datetime.now(dt.timezone.utc))
            if SOAR_MODE == "SHUFFLE_WEBHOOK":
                cur.execute(
                    """
                    INSERT INTO response_executions(
                        execution_id,request_id,executor_mode,execution_status,request_payload,started_at
                    ) VALUES (%s,%s,'SHUFFLE_WEBHOOK','DISPATCHING',%s::jsonb,%s)
                    """,
                    (row["execution_id"], row["request_id"],
                     json.dumps(audit_payload(row)), row["started_at"]),
                )
        conn.commit()
    return row


def execute_lab_simulator(row: dict[str, Any], payload: dict[str, Any]) -> None:
    execution_id = row["execution_id"]
    control_id = uuid.uuid4()
    now = dt.datetime.now(dt.timezone.utc)
    expires_at = now + dt.timedelta(seconds=int(row["requested_ttl_seconds"]))
    result = audit_result(
        row, "SUCCEEDED",
        completed_at=now.isoformat(),
        control={
            "control_id": str(control_id),
            "type": row["requested_action"],
            "target_type": row["target_type"],
            "target_value": row["target_value"],
            "temporary": True,
            "activated_at": now.isoformat(),
            "expires_at": expires_at.isoformat(),
        },
        warning="LAB_SIMULATOR changes project state only.",
    )
    with connect_db() as conn:
        with conn.cursor() as cur:
            cur.execute("""
                SELECT request_status,dispatch_attempts FROM response_requests WHERE request_id=%s FOR UPDATE
            """, (row["request_id"],))
            claimed = cur.fetchone()
            if (claimed["request_status"] != "DISPATCHING"
                    or claimed["dispatch_attempts"] != row["dispatch_attempts"]):
                return
            cur.execute(
                """
                INSERT INTO response_executions(
                    execution_id, request_id, executor_mode, execution_status,
                    request_payload, result_payload, started_at, completed_at
                ) VALUES (%s,%s,'LAB_SIMULATOR','SUCCEEDED',%s::jsonb,%s::jsonb,%s,%s)
                """,
                (execution_id, row["request_id"], json.dumps(payload, default=json_default), json.dumps(result), now, now),
            )
            cur.execute(
                """
                INSERT INTO temporary_controls(
                    control_id,request_id,execution_id,control_type,target_type,target_value,
                    active,activated_at,expires_at,metadata
                ) VALUES (%s,%s,%s,%s,%s,%s,TRUE,%s,%s,%s::jsonb)
                ON CONFLICT (request_id) DO NOTHING
                """,
                (
                    control_id, row["request_id"], execution_id, row["requested_action"], row["target_type"],
                    row["target_value"], now, expires_at,
                    json.dumps({"scope": "LAB_ONLY", "real_control_modified": False}),
                ),
            )
            cur.execute(
                """
                UPDATE response_requests
                   SET request_status='SUCCEEDED', dispatched_at=%s, completed_at=%s,
                       expires_at=%s, external_execution_id=%s, last_error=NULL, updated_at=NOW()
                 WHERE request_id=%s
                """,
                (now, now, expires_at, str(execution_id), row["request_id"]),
            )
        conn.commit()
    publish(RESULT_TOPIC, str(row["request_id"]), result)
    log.info("lab_response_succeeded request_id=%s target=%s expires_at=%s", row["request_id"], row["target_value"], expires_at.isoformat())


# Explicit rejections. Server errors and timeouts can follow acceptance.
REJECTED_HTTP = {400, 401, 403, 404, 405, 413, 415, 422}


def safe_external_id(value: Any, secret: str) -> str | None:
    if not isinstance(value, str) or not value or len(value) > 250:
        return None
    return value if not secret or secret not in value else None


def record_dispatch(row: dict[str, Any], status: str, *, external_id: str | None = None,
                    error: str | None = None) -> None:
    now = dt.datetime.now(dt.timezone.utc)
    completed = now if status == "FAILED" else None
    result = audit_result(
        row, status, external_execution_id=external_id, error=error,
        completed_at=completed.isoformat() if completed else None,
    )
    with connect_db() as conn:
        with conn.cursor() as cur:
            cur.execute("SELECT request_status FROM response_requests WHERE request_id=%s FOR UPDATE",
                        (row["request_id"],))
            state = cur.fetchone()["request_status"]
            if state in {"SUCCEEDED", "FAILED"}:
                # A fast callback wins. Fill in identity if it did not supply one.
                if status == "DISPATCHED":
                    cur.execute("""
                        UPDATE response_executions SET external_execution_id=COALESCE(external_execution_id,%s)
                         WHERE execution_id=%s
                    """, (external_id, row["execution_id"]))
                    cur.execute("""
                        UPDATE response_requests SET external_execution_id=COALESCE(external_execution_id,%s),
                               dispatched_at=COALESCE(dispatched_at,%s),updated_at=NOW()
                         WHERE request_id=%s
                    """, (external_id, row["started_at"], row["request_id"]))
                return
            if state != "DISPATCHING":
                return
            cur.execute("""
                UPDATE response_executions
                   SET execution_status=%s,external_execution_id=%s,error_text=%s,
                       result_payload=%s::jsonb,completed_at=%s
                 WHERE execution_id=%s AND execution_status='DISPATCHING'
            """, (status, external_id, error, json.dumps(result), completed, row["execution_id"]))
            if cur.rowcount != 1:
                raise RuntimeError("Missing reserved Shuffle execution")
            cur.execute("""
                UPDATE response_requests SET request_status=%s,external_execution_id=%s,
                       last_error=%s,completed_at=%s,dispatched_at=%s,updated_at=NOW()
                 WHERE request_id=%s AND request_status='DISPATCHING'
            """, (status, external_id, error, completed,
                  row["started_at"] if status == "DISPATCHED" else None, row["request_id"]))
        conn.commit()
    if status in {"FAILED", "OUTCOME_UNKNOWN"}:
        publish(RESULT_TOPIC, str(row["request_id"]), result)


def execute_shuffle_webhook(row: dict[str, Any], audit: dict[str, Any]) -> None:
    token = callback_token()
    if not SHUFFLE_WEBHOOK_URL or not token:
        record_dispatch(row, "FAILED", error="Shuffle webhook or callback credential missing")
        return
    private = build_shuffle_payload(audit, f"{GATEWAY_PUBLIC_URL}/api/v1/shuffle/callback", token)
    body = json.dumps(private).encode("utf-8")
    headers = {"Content-Type": "application/json", "Accept": "application/json"}
    if SHUFFLE_AUTH_HEADER and SHUFFLE_AUTH_VALUE:
        headers[SHUFFLE_AUTH_HEADER] = SHUFFLE_AUTH_VALUE
    req = urllib.request.Request(SHUFFLE_WEBHOOK_URL, data=body, headers=headers, method="POST")
    try:
        with urllib.request.urlopen(req, timeout=20) as resp:
            if not 200 <= resp.status < 300:
                record_dispatch(row, "OUTCOME_UNKNOWN", error="Unexpected Shuffle HTTP status")
                return
            try:
                data = json.loads(resp.read())
            except (ValueError, UnicodeError):
                data = {}
    except urllib.error.HTTPError as exc:
        status = "FAILED" if exc.code in REJECTED_HTTP else "OUTCOME_UNKNOWN"
        record_dispatch(row, status, error=f"Shuffle HTTP {exc.code}")
        return
    except (OSError, ValueError, urllib.error.URLError):
        record_dispatch(row, "OUTCOME_UNKNOWN", error="Shuffle transport outcome uncertain")
        return
    external_id = None
    if isinstance(data, dict):
        external_id = safe_external_id(data.get("execution_id") or data.get("executionId") or data.get("id"), token)
    record_dispatch(row, "DISPATCHED", external_id=external_id)


def fail_simulator(row: dict[str, Any], error: Exception) -> None:
    text = type(error).__name__
    now = dt.datetime.now(dt.timezone.utc)
    result = audit_result(row, "FAILED", error=text, completed_at=now.isoformat())
    with connect_db() as conn:
        with conn.cursor() as cur:
            cur.execute("""
                UPDATE response_requests SET request_status='FAILED',last_error=%s,
                       completed_at=%s,updated_at=NOW()
                 WHERE request_id=%s AND request_status='DISPATCHING' AND dispatch_attempts=%s
            """, (text, now, row["request_id"], row["dispatch_attempts"]))
            if cur.rowcount != 1:
                return
            cur.execute("""
                INSERT INTO response_executions(
                    execution_id,request_id,executor_mode,execution_status,request_payload,
                    result_payload,error_text,started_at,completed_at
                ) VALUES (%s,%s,'LAB_SIMULATOR','FAILED',%s::jsonb,%s::jsonb,%s,%s,%s)
            """, (row["execution_id"], row["request_id"], json.dumps(audit_payload(row)),
                  json.dumps(result), text, row["started_at"], now))
        conn.commit()
    publish(RESULT_TOPIC, str(row["request_id"]), result)


def expire_lab_controls() -> int:
    now = dt.datetime.now(dt.timezone.utc)
    with connect_db() as conn:
        with conn.cursor() as cur:
            cur.execute(
                """
                UPDATE temporary_controls
                   SET active=FALSE, deactivated_at=%s,
                       metadata=metadata || '{"expired_automatically":true}'::jsonb
                 WHERE active=TRUE AND expires_at<=%s
                 RETURNING request_id,control_id,target_value,expires_at
                """,
                (now, now),
            )
            rows = cur.fetchall()
            for item in rows:
                cur.execute(
                    """
                    UPDATE response_requests
                       SET request_status='EXPIRED', updated_at=NOW()
                     WHERE request_id=%s AND executor_mode='LAB_SIMULATOR'
                    """,
                    (item["request_id"],),
                )
        conn.commit()
    for item in rows:
        publish(
            RESULT_TOPIC,
            str(item["request_id"]),
            {
                "schema_version": "0.8.0",
                "request_id": str(item["request_id"]),
                "status": "EXPIRED",
                "executor_mode": "LAB_SIMULATOR",
                "control_id": str(item["control_id"]),
                "target_value": item["target_value"],
                "expires_at": item["expires_at"].isoformat(),
            },
        )
    return len(rows)



def recover_stale_dispatches() -> int:
    """Quarantine interrupted external calls; only the local simulator is replayable."""
    with connect_db() as conn:
        with conn.cursor() as cur:
            cur.execute("""
                UPDATE response_requests
                   SET request_status=CASE WHEN executor_mode='LAB_SIMULATOR'
                                      THEN 'APPROVED_PENDING_DISPATCH' ELSE 'OUTCOME_UNKNOWN' END,
                       last_error='Interrupted dispatch', updated_at=NOW()
                 WHERE request_status='DISPATCHING' AND updated_at < NOW() - INTERVAL '2 minutes'
                 RETURNING request_id, request_status
            """)
            rows = cur.fetchall()
            for row in rows:
                if row["request_status"] == "OUTCOME_UNKNOWN":
                    cur.execute("""
                        UPDATE response_executions
                           SET execution_status='OUTCOME_UNKNOWN', error_text='Interrupted dispatch'
                         WHERE request_id=%s AND execution_status='DISPATCHING'
                    """, (row["request_id"],))
        conn.commit()
    return len(rows)


def worker_loop() -> None:
    log.info("soar_worker_start mode=%s request_topic=%s result_topic=%s", SOAR_MODE, REQUEST_TOPIC, RESULT_TOPIC)
    while not stop_event.is_set():
        row = None
        try:
            recover_stale_dispatches()
            expire_lab_controls()
            row = fetch_claimable()
            if row:
                payload = audit_payload(row)
                publish(REQUEST_TOPIC, str(row["request_id"]), payload)
                if SOAR_MODE == "LAB_SIMULATOR":
                    execute_lab_simulator(row, payload)
                else:
                    execute_shuffle_webhook(row, payload)
                continue
        except Exception as exc:
            log.error("SOAR worker error request_id=%s error_type=%s",
                      row["request_id"] if row else None, type(exc).__name__)
            if row:
                try:
                    if row["executor_mode"] == "SHUFFLE_WEBHOOK":
                        record_dispatch(row, "OUTCOME_UNKNOWN", error="Interrupted dispatch")
                    else:
                        fail_simulator(row, exc)
                except Exception as persist_error:
                    log.error("SOAR failure persistence error_type=%s", type(persist_error).__name__)
        stop_event.wait(POLL_INTERVAL_SECONDS)


class ShuffleCallback(BaseModel):
    request_id: uuid.UUID
    status: str = Field(pattern="^(SUCCEEDED|FAILED)$")
    external_execution_id: str | None = Field(default=None, max_length=250)
    result: dict[str, Any] = Field(default_factory=dict)
    expires_at: dt.datetime | None = None


@asynccontextmanager
async def lifespan(_: FastAPI):
    global worker_thread
    stop_event.clear()
    worker_thread = threading.Thread(target=worker_loop, name="soclab-soar-worker", daemon=True)
    worker_thread.start()
    yield
    stop_event.set()
    if worker_thread:
        worker_thread.join(timeout=5)
    global producer
    if producer is not None:
        try:
            producer.flush(timeout=5)
            producer.close(timeout=5)
        except Exception:
            pass
        producer = None


app = FastAPI(
    title="SOC Lab SOAR Gateway",
    version=APP_VERSION,
    description="Human-approved response dispatcher. LAB_SIMULATOR by default; optional Shuffle webhook mode.",
    lifespan=lifespan,
)


@app.get("/api/health")
def health():
    try:
        with connect_db() as conn, conn.cursor() as cur:
            cur.execute("SELECT 1")
            cur.fetchone()
    except Exception as exc:
        raise HTTPException(503, f"database unavailable: {type(exc).__name__}") from exc
    return {
        "status": "ok",
        "version": APP_VERSION,
        "soar_policy_version": SOAR_POLICY_VERSION,
        "execution_mode": SOAR_MODE,
        "shuffle_webhook_configured": bool(SHUFFLE_WEBHOOK_URL),
        "safety_scope": "LAB_ONLY_TEMPORARY_RESPONSE",
    }


def safe_callback_result(value: Any, token: str) -> Any:
    """Remove credential-bearing fields and redact any echoed token."""
    if isinstance(value, dict):
        return {
            key.replace(token, "[REDACTED]"): safe_callback_result(item, token)
            for key, item in value.items()
            if key.lower() not in {"callback", "token", "x-soc-lab-callback-token"}
        }
    if isinstance(value, list):
        return [safe_callback_result(item, token) for item in value]
    if isinstance(value, str):
        return value.replace(token, "[REDACTED]")
    return value


@app.post("/api/v1/shuffle/callback")
def shuffle_callback(body: ShuffleCallback, x_soc_lab_callback_token: str | None = Header(default=None)):
    token = callback_token()
    if not token or not hmac.compare_digest((x_soc_lab_callback_token or "").encode(), token.encode()):
        raise HTTPException(401, "invalid callback token")
    completed = dt.datetime.now(dt.timezone.utc)
    callback_result = safe_callback_result(body.result, token)
    supplied_id = safe_external_id(body.external_execution_id, token)
    with connect_db() as conn:
        with conn.cursor() as cur:
            cur.execute("""
                SELECT request_id,requested_ttl_seconds,request_status,executor_mode,
                       external_execution_id,expires_at
                  FROM response_requests WHERE request_id=%s FOR UPDATE
            """, (body.request_id,))
            row = cur.fetchone()
            if not row:
                raise HTTPException(404, "response request not found")
            if row["executor_mode"] != "SHUFFLE_WEBHOOK":
                raise HTTPException(409, "request has no Shuffle execution")
            cur.execute("""
                SELECT execution_id,execution_status,external_execution_id,request_payload,result_payload
                  FROM response_executions WHERE request_id=%s AND executor_mode='SHUFFLE_WEBHOOK'
                 ORDER BY started_at DESC LIMIT 2
            """, (body.request_id,))
            executions = cur.fetchall()
            if len(executions) != 1:
                raise HTTPException(409, "request has no unambiguous Shuffle execution")
            execution = executions[0]
            external_id = execution["external_execution_id"]
            if external_id and supplied_id and external_id != supplied_id:
                raise HTTPException(409, "external execution identity mismatch")
            if row["request_status"] in {"SUCCEEDED", "FAILED"}:
                stored = execution["result_payload"]
                if (row["request_status"] == execution["execution_status"] == body.status
                        and stored.get("result", stored) == callback_result
                        and (not supplied_id or supplied_id == external_id)
                        and (body.expires_at is None or body.expires_at == row["expires_at"])):
                    return {"accepted": True, "duplicate": True, "request_id": str(body.request_id),
                            "execution_id": str(execution["execution_id"]), "status": body.status}
                raise HTTPException(409, "incompatible terminal callback")
            pending = {"DISPATCHING", "DISPATCHED", "OUTCOME_UNKNOWN"}
            if row["request_status"] not in pending or execution["execution_status"] not in pending:
                raise HTTPException(409, "request is not awaiting a Shuffle outcome")
            expires_at = body.expires_at
            if body.status == "SUCCEEDED" and expires_at is None:
                expires_at = completed + dt.timedelta(seconds=row["requested_ttl_seconds"])
            last_error = "Shuffle workflow reported failure" if body.status == "FAILED" else None
            external_id = external_id or supplied_id
            result = {
                **{key: value for key, value in execution["request_payload"].items() if key != "callback"},
                "schema_version": "0.8.0",
                "request_id": str(body.request_id),
                "execution_id": str(execution["execution_id"]),
                "status": body.status,
                "executor_mode": "SHUFFLE_WEBHOOK",
                "external_execution_id": external_id,
                "expires_at": expires_at.isoformat() if expires_at else None,
                "completed_at": completed.isoformat(),
                "result": callback_result,
            }
            result = safe_callback_result(result, token)
            cur.execute("""
                UPDATE response_executions SET execution_status=%s,external_execution_id=%s,
                       result_payload=%s::jsonb,completed_at=%s,error_text=%s
                 WHERE execution_id=%s
            """, (body.status, external_id, json.dumps(result), completed, last_error, execution["execution_id"]))
            cur.execute("""
                UPDATE response_requests SET request_status=%s,external_execution_id=%s,
                       completed_at=%s,expires_at=%s,last_error=%s,updated_at=NOW()
                 WHERE request_id=%s
            """, (body.status, external_id, completed, expires_at, last_error, body.request_id))
        conn.commit()
    publish(RESULT_TOPIC, str(body.request_id), result)
    return {"accepted": True, **result}


@app.post("/api/v1/maintenance/expire")
def expire_now():
    return {"expired_controls": expire_lab_controls()}
